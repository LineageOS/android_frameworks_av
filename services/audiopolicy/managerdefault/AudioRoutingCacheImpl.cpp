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

#define LOG_TAG "AudioPolicyManager::RoutingCache"

#include "AudioPolicyManager.h"
#include "AudioRoutingCache.h"

#include <com_android_media_audio.h>
#include <cstring>
#include <cutils/ashmem.h>
#include <sys/mman.h>
#include <utils/Log.h>

namespace android {

AudioRoutingCache::AudioRoutingCache(int fd){
    const size_t size = sizeof(AudioRoutingStateQueueLayout);
    if (fd >= 0) {
        mFd.reset(dup(fd));
    }
    if (mFd.get() < 0) {
        ALOGE("%s: Invalid fd provided for routing cache", __func__);
        return;
    }

    void* data = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, mFd.get(), 0);
    if (data == MAP_FAILED) {
        ALOGE("%s: Failed to mmap routing cache: %s", __func__, strerror(errno));
        mFd.reset();
        return;
    }

    mLayout = static_cast<AudioRoutingStateQueueLayout*>(data);

    // Since this FD is exclusively allocated for this APM instance, we should initialize it.
    memset(data, 0, size);

    mLayout->queue.magic = AudioRoutingStateQueue::kMagic;
    mLayout->queue.version = AudioRoutingStateQueue::kVersion;
    mLayout->queueForVolume.magic = AudioRoutingStateQueue::kMagic;
    mLayout->queueForVolume.version = AudioRoutingStateQueue::kVersion;

    mLayout->queue.advanceActiveIndex(0);
    mLayout->queueForVolume.advanceActiveIndex(0);
}

AudioRoutingCache::~AudioRoutingCache() {
    if (mLayout != nullptr) {
        munmap(mLayout, sizeof(AudioRoutingStateQueueLayout));
        mLayout = nullptr;
    }
}

void AudioPolicyManager::initRoutingCache(int fd) {
    if (!com::android::media::audio::audio_service_routing_cache_shared_memory()) {
        ALOGV("%s: Feature disabled", __func__);
        return;
    }

    mRoutingCache = std::make_shared<AudioRoutingCache>(fd);
    if (mRoutingCache->getQueue(/*forVolume=*/false) == nullptr) {
        mRoutingCache.reset();
        return;
    }

    auto* queue = mRoutingCache->getQueue(/*forVolume=*/false);
    auto* queueForVolume = mRoutingCache->getQueue(/*forVolume=*/true);

    auto* cacheData = &queue->getActiveData();
    auto* cacheDataForVolume = &queueForVolume->getActiveData();

    // Static Initialization: Populate attributes mapping
    AudioProductStrategyVector strategies;
    mEngine->listAudioProductStrategies(strategies);

    AudioAttributeCacheSet usedAttrCache;
    uint32_t cacheIdx = 0;
    for (const auto& aps : strategies) {
        AttributesVector attributes = mEngine->getAllAttributesForProductStrategy(aps.getId());

        for (const auto& attribute : attributes) {
            AudioAttributeCache aac = {};
            aac.attr = attribute;

            if (cacheIdx < kMaxCachedAttributes && usedAttrCache.find(aac) == usedAttrCache.end()) {
                usedAttrCache.insert(aac);
                cacheData->attributes[cacheIdx] = aac;
                cacheDataForVolume->attributes[cacheIdx] = aac;
                cacheIdx++;
            } else if (cacheIdx >= kMaxCachedAttributes) {
                ALOGE("%s: Exceeded max cached attributes (%u), skipping attribute",
                      __func__, kMaxCachedAttributes);
            }
        }
    }
    cacheData->numCachedAttributes = cacheIdx;
    cacheDataForVolume->numCachedAttributes = cacheIdx;

    ALOGI("%s: Routing cache initialized with %u attributes and %u attributes for volume", __func__,
          cacheData->numCachedAttributes, cacheDataForVolume->numCachedAttributes);
    updateRoutingCache();
}

void AudioPolicyManager::updateRoutingCache() {
    if (mRoutingCache == nullptr || mRoutingCache->getQueue(/*forVolume=*/false) == nullptr) {
        return;
    }

    auto updateCache = [&](bool forVolume) {
        auto* queue = mRoutingCache->getQueue(forVolume);
        auto& activeCache = queue->getActiveData();

        uint32_t nextIdx = queue->getNextIndex();
        auto& nextCache = queue->getNextData();

        const uint32_t rawNumAttrs = activeCache.numCachedAttributes;
        if (rawNumAttrs > kMaxCachedAttributes) {
            ALOGE("%s: activeCache.numCachedAttributes %u exceeds max %u", __func__,
                  rawNumAttrs, kMaxCachedAttributes);
            return;
        }
        const uint32_t numAttrs = std::min(rawNumAttrs, kMaxCachedAttributes);

        std::vector<AudioAttributeCache> shadowAttributes(numAttrs);

        for (uint32_t i = 0; i < numAttrs; i++) {
            shadowAttributes[i].attr = activeCache.attributes[i].attr;

            DeviceVector devices;
            // Bypass dynamic UID routing for cache
            getDevicesForAttributesInternal(
                    shadowAttributes[i].attr, 0 /*uid*/, devices, nullptr /*preferredDevice*/,
                    forVolume, false /*fromCache*/);

            shadowAttributes[i].numDevices = std::min((uint32_t) devices.size(),
                                                      kMaxDevicesPerAttribute);
            ALOGW_IF(shadowAttributes[i].numDevices < devices.size(),
                     "%s: truncated number of devices from %zu to %u", __func__, devices.size(),
                  kMaxDevicesPerAttribute);

            for (uint32_t d = 0; d < shadowAttributes[i].numDevices; d++) {
                const sp<DeviceDescriptor>& desc = devices[d];
                shadowAttributes[i].deviceTypes[d] = desc->type();
                ALOGW_IF(strlcpy(shadowAttributes[i].deviceAddresses[d], desc->address().c_str(),
                                 kMaxDevicesAddressLen) >= kMaxDevicesAddressLen,
                         "%s: device address truncation", __func__);
            }
        }

        uint64_t begin_seq = nextCache.sequenceLock.write_begin();
        nextCache.numCachedAttributes = numAttrs;
        for (uint32_t i = 0; i < numAttrs; i++) {
            nextCache.attributes[i] = shadowAttributes[i];
        }
        nextCache.sequenceLock.write_end(begin_seq);

        queue->advanceActiveIndex(nextIdx);
    };

    updateCache(/*forVolume=*/false);
    updateCache(/*forVolume=*/true);
}

void AudioPolicyManager::releaseRoutingCache() {
    mRoutingCache.reset();
}

} // namespace android