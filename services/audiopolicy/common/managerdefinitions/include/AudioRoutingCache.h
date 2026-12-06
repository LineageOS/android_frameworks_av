/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <android-base/unique_fd.h>
#include <atomic>
#include <cinttypes>
#include <log/log.h>
#include <optional>
#include <stdint.h>
#include <string_view>
#include <sys/types.h>
#include <system/audio.h>
#include <unistd.h>
#include <unordered_set>
#include <vector>

namespace android {

// Maximum limits to ensure fixed-size shared memory structure.
// NOTE: If any of these constants are changed, the corresponding memory size constants
// (QUEUE_BYTE_SIZE and MIN_LAYOUT_SIZE) in AudioRoutingCache.java and relevant test
// fixtures (AudioRoutingCacheTest, AudioServiceTest) MUST also be updated.
inline constexpr uint32_t kMaxDevicesPerAttribute = 4;
inline constexpr uint32_t kMaxDevicesAddressLen = AUDIO_DEVICE_MAX_ADDRESS_LEN;
inline constexpr uint32_t kMaxCachedAttributes = 64;

/**
 * Structure representing a single AudioAttributes entry in shared memory,
 * along with the devices it routes to.
 */
struct AudioAttributeCache {
    audio_attributes_t attr;

    // Routing information for this specific attribute
    uint32_t numDevices;
    uint32_t deviceTypes[kMaxDevicesPerAttribute];
    char deviceAddresses[kMaxDevicesPerAttribute][kMaxDevicesAddressLen];

    struct Hash {
        size_t operator()(const AudioAttributeCache& a) const {
            std::size_t h1 = std::hash<uint32_t>{}(a.attr.usage);
            std::size_t h2 = std::hash<uint32_t>{}(a.attr.content_type);
            std::size_t h3 = std::hash<uint32_t>{}(a.attr.flags);
            std::size_t h4 = std::hash<uint32_t>{}(a.attr.source);
            std::string_view tagsStr(a.attr.tags,
                    strnlen(a.attr.tags, AUDIO_ATTRIBUTES_TAGS_MAX_SIZE));
            std::size_t h5 = std::hash<std::string_view>{}(tagsStr);
            return h1 ^ (h2 << 1) ^ (h3 << 2) ^ (h4 << 3) ^ (h5 << 4);
        }
    };

    struct Equal {
        bool operator()(const AudioAttributeCache& lhs, const AudioAttributeCache& rhs) const {
            return lhs.attr.usage == rhs.attr.usage &&
                   lhs.attr.content_type == rhs.attr.content_type &&
                   lhs.attr.flags == rhs.attr.flags &&
                   lhs.attr.source == rhs.attr.source &&
                   strncmp(lhs.attr.tags, rhs.attr.tags, AUDIO_ATTRIBUTES_TAGS_MAX_SIZE) == 0;
        }
    };
};

using AudioAttributeCacheSet = std::unordered_set<AudioAttributeCache,
        AudioAttributeCache::Hash, AudioAttributeCache::Equal>;

/**
 * A SequenceLock implementing lock-free reads and writes.
 * A sequence counter is incremented before and after each write.
 *
 * The writes are executed from audioserver and reads are coming from systemserver.
 */
struct SequenceLock {
    std::atomic<uint64_t> seq;

    /** Method for start writing. Returns the modified sequence counter. */
    uint64_t write_begin() {
        // We can use relaxed instructions to increment the counter since we
        // are externally synchronized by the caller (typically APM in audioserver).
        // The std::atomic_thread_fence below ensures that the counter updates don't get
        // interleaved with the copy to the data.
        uint64_t s = seq.load(std::memory_order_relaxed);
        // Must be initially unlocked
        LOG_ALWAYS_FATAL_IF((s & 1) != 0, "%s: SequenceLock write is inconsistent: %"
                            PRIu64 "!", __func__, s);
        uint64_t updated;
        // atomics do not assert on overflow, but plain ints do.
        (void) __builtin_add_overflow(s, 1, &updated);
        const uint64_t found = seq.exchange(updated, std::memory_order_relaxed);
        LOG_ALWAYS_FATAL_IF(found != s,
                            "%s: SequenceLock changed underneath, found:%"
                            PRIu64 " != prior:%" PRIu64, __func__, found, s);
        std::atomic_thread_fence(std::memory_order_release);
        return updated;
    }

    void write_end(uint64_t begin_seq) {
        uint64_t s = seq.load(std::memory_order_relaxed);
        uint64_t updated;
        // atomics do not assert on overflow, but plain ints do.
        (void) __builtin_add_overflow(s, 1, &updated);
        const uint64_t found = seq.exchange(updated, std::memory_order_release);
        LOG_ALWAYS_FATAL_IF(found != begin_seq,
                            "%s: SequenceLock changed underneath, found:%"
                            PRIu64 " != begin_seq:%" PRIu64, __func__, found, begin_seq);
    }

    uint64_t read_begin() const {
        return seq.load(std::memory_order_acquire);
    }

    bool read_retry_end(uint64_t begin_seq) const {
        std::atomic_thread_fence(std::memory_order_acquire);
        uint64_t end_seq = seq.load(std::memory_order_relaxed);
        return (begin_seq == end_seq) && !(begin_seq & 1);
    }
};

/**
 * The root structure of the shared memory region.
 *
 *  We are mapping this raw memory directly into a ByteBuffer and reading it offset-by-offset on the
 *  JNI/Java side, explicit alignment prevents unexpected padding bytes from being silently inserted
 *  by the compiler
 */
struct alignas(8) AudioRoutingCacheData {
    SequenceLock sequenceLock;
    uint32_t numCachedAttributes;
    AudioAttributeCache attributes[kMaxCachedAttributes];

    // Helper method to safely read the cache using the sequence lock.
    // outSequence: if not null, will be populated with the sequence number of the consistent read.
    // Returns the vector of entries on success, or std::nullopt if it fails to read consistently.
    std::optional<std::vector<AudioAttributeCache>> read(uint64_t *outSequence = nullptr) const {
        uint64_t seqBegin = sequenceLock.read_begin();
        if (seqBegin == 0) {
            ALOGW("%s: AudioRoutingCacheData unavailable before write!", __func__);
            return std::nullopt;
        }
        if (seqBegin & 1) {
            return std::nullopt;
        }

        uint32_t numAttrs = *const_cast<const volatile uint32_t*>(&numCachedAttributes);
        if (numAttrs > kMaxCachedAttributes) {
            ALOGE("%s: Invalid numCachedAttributes %u exceeds max %u", __func__,
                  numAttrs, kMaxCachedAttributes);
            return std::nullopt;
        }

        std::vector<AudioAttributeCache> localEntries;
        localEntries.reserve(numAttrs);
        for (uint32_t i = 0; i < numAttrs; i++) {
            // should be ok since AudioAttributeCache is POD
            localEntries.push_back(attributes[i]);
        }

        if (sequenceLock.read_retry_end(seqBegin)) {
            if (outSequence != nullptr) {
                *outSequence = seqBegin;
            }
            return localEntries;
        }

        return std::nullopt;
    }
};

struct alignas(8) AudioRoutingStateQueue {
    static constexpr uint32_t kSpinMaxRetry = 8;
    static constexpr uint32_t kMagic = 0x41524348; // "ARCH"
    static constexpr uint32_t kVersion = 1;

    uint32_t magic;
    uint32_t version;

    std::atomic<uint32_t> activeIndex;
    uint32_t reserved;
    AudioRoutingCacheData data[2];

    AudioRoutingCacheData& getNextData() {
        return data[getNextIndex()];
    }

    AudioRoutingCacheData& getActiveData() {
        return data[activeIndex.load(std::memory_order_relaxed)];
    }

    uint32_t getNextIndex() {
        return activeIndex.load(std::memory_order_relaxed) ^ 1;
    }

    void advanceActiveIndex(uint32_t nextIndex) {
        activeIndex.store(nextIndex, std::memory_order_release);
    }

    std::optional<std::vector<AudioAttributeCache>> read(uint64_t *outSequence = nullptr) const {
        uint32_t spinCnt = kSpinMaxRetry;
        while (spinCnt-- > 0) {
            uint32_t index = activeIndex.load(std::memory_order_acquire);
            auto res = data[index].read(outSequence);
            if (res.has_value()) {
                return res;
            }
        }
        ALOGW("%s: Failed reading AudioRoutingCacheData!", __func__);
        return std::nullopt;
    }
};

struct alignas(8) AudioRoutingStateQueueLayout {
    AudioRoutingStateQueue queue;
    AudioRoutingStateQueue queueForVolume;
};

class AudioRoutingCache {
public:
    explicit AudioRoutingCache(int fd = -1);
    ~AudioRoutingCache();

    AudioRoutingStateQueue* getQueue(bool forVolume) const {
        if (!mLayout) return nullptr;
        return forVolume ? &mLayout->queueForVolume : &mLayout->queue;
    }
    int getFd() const { return mFd.get(); }

private:
    AudioRoutingStateQueueLayout* mLayout = nullptr;
    ::android::base::unique_fd mFd;
};

} // namespace android

