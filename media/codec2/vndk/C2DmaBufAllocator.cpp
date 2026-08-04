/*
 * Copyright (C) 2020 The Android Open Source Project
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

//#define LOG_NDEBUG 0
#define LOG_TAG "C2DmaBufAllocator"
#define ATRACE_TAG  ATRACE_TAG_VIDEO

#include <BufferAllocator/BufferAllocator.h>
#include <android-base/no_destructor.h>
#include <C2BlockInternal.h>
#include <C2Buffer.h>
#include <C2Debug.h>
#include <C2DmaBufAllocator.h>
#include <C2ErrnoUtils.h>
#include <C2LinearBufferMapperRegistry.h>

#include <linux/ion.h>
#include <sys/mman.h>
#include <unistd.h>  // getpagesize, size_t, close, dup
#include <utils/Log.h>
#include <utils/Trace.h>

#include <chrono>
#include <list>

#include <android-base/properties.h>
#include <media/stagefright/foundation/Mutexed.h>
#include <C2PlatformFeatures.h>

namespace android {

namespace {
    constexpr size_t USAGE_LRU_CACHE_SIZE = 1024;

    // max padding after ion/dmabuf allocations in bytes
    constexpr uint32_t MAX_PADDING = 0x8000; // 32KB

    typedef std::chrono::steady_clock::time_point TimePoint;
    static TimePoint now() {
        return std::chrono::steady_clock::now();
    }

    // Defer initialization of BufferAllocator to first use to avoid file I/O
    // (opening /dev/ion or /dev/dma_heap) during library load, which affects
    // startup latency of processes that link but do not use this library.
    static BufferAllocator& getBufferAllocator() {
        static android::base::NoDestructor<BufferAllocator> sBufferAllocator;
        return *sBufferAllocator;
    }
}

/* =========================== BUFFER HANDLE =========================== */
/**
 * Buffer handle
 *
 * Stores dmabuf fd & metadata
 *
 * This handle will not capture mapped fd-s as updating that would require a
 * global mutex.
 */

struct C2HandleBuf : public C2Handle {
    C2HandleBuf(int bufferFd, size_t size)
        : C2Handle(cHeader),
          mFds{bufferFd},
          mInts{int(size & 0xFFFFFFFF), int((uint64_t(size) >> 32) & 0xFFFFFFFF), kMagic} {}

    static bool IsValid(const C2Handle* const o);

    int bufferFd() const { return mFds.mBuffer; }
    size_t size() const {
        return size_t(unsigned(mInts.mSizeLo)) | size_t(uint64_t(unsigned(mInts.mSizeHi)) << 32);
    }

   protected:
    struct {
        int mBuffer;  // dmabuf fd
    } mFds;
    struct {
        int mSizeLo;  // low 32-bits of size
        int mSizeHi;  // high 32-bits of size
        int mMagic;
    } mInts;

   private:
    typedef C2HandleBuf _type;
    enum {
        kMagic = '\xc2io\x00',
        numFds = sizeof(mFds) / sizeof(int),
        numInts = sizeof(mInts) / sizeof(int),
        version = sizeof(C2Handle)
    };
    // constexpr static C2Handle cHeader = { version, numFds, numInts, {} };
    const static C2Handle cHeader;
};

/* =========================== DMABUF ALLOCATION =========================== */
class C2DmaBufAllocation : public C2LinearAllocation {
   public:
    /* Interface methods */
    virtual c2_status_t map(size_t offset, size_t size, C2MemoryUsage usage, C2Fence* fence,
                            void** addr /* nonnull */) override;
    virtual c2_status_t unmap(void* addr, size_t size, C2Fence* fenceFd) override;
    virtual ~C2DmaBufAllocation() override;
    virtual const C2Handle* handle() const override;
    virtual id_t getAllocatorId() const override;
    virtual bool equals(const std::shared_ptr<C2LinearAllocation>& other) const override;


    /**
      * Constructs an allocation via a new allocation.
      *
      * @param alloc     allocator
      * @param allocSize size used for the allocator
      * @param capacity  capacity advertised to the client
      * @param heap_name name of the dmabuf heap (device)
      * @param flags     flags
      * @param id        allocator id
      */
    C2DmaBufAllocation(size_t allocSize, size_t capacity,
                       C2String heap_name, unsigned flags, C2Allocator::id_t id);

    /**
      * Constructs an allocation by wrapping an existing allocation.
      *
      * @param size    capacity advertised to the client
      * @param shareFd dmabuf fd of the wrapped allocation
      * @param id      allocator id
      */
    C2DmaBufAllocation(size_t size, int shareFd, C2Allocator::id_t id);

    c2_status_t status() const;

    friend c2_status_t MapDmaBufAllocation(
            const std::shared_ptr<C2LinearAllocation> &allocation,
            size_t offset, size_t size, C2MemoryUsage usage, C2Fence* fence, void** addr,
            uint32_t mappingTag);

   protected:
    virtual c2_status_t mapInternal(size_t mapSize, size_t mapOffset, size_t alignmentBytes,
                                    int prot, int flags, void** base, void** addr,
                                    C2LinearMapFn mapFn);

    C2Allocator::id_t mId;
    C2HandleBuf mHandle;
    c2_status_t mInit;
    struct Mapping {
        void* addr;
        size_t alignmentBytes;
        size_t size;
        size_t offset;
        C2MemoryUsage usage;
        int refCount;
        C2LinearUnmapFn unmapFn;
        uint32_t mappingTag;
    };
    Mutexed<std::list<Mapping>> mMappings;

   private:
    c2_status_t map(size_t offset, size_t size, C2MemoryUsage usage, C2Fence* fence,
                    void** addr /* nonnull */, C2LinearMapFn mapFn,
                    C2LinearUnmapFn unmapFn, uint32_t mappingTag = 0);

    friend class C2DmaBufAllocator;
    friend c2_status_t MapDmaBufAllocation(
            const std::shared_ptr<C2LinearAllocation> &allocation,
            size_t offset, size_t size, C2MemoryUsage usage, C2Fence* fence, void** addr,
            uint32_t mappingTag);

    // TODO: we could make this encapsulate shared_ptr and copiable
    C2_DO_NOT_COPY(C2DmaBufAllocation);
};

const C2Handle C2HandleBuf::cHeader = {
        C2HandleBuf::version, C2HandleBuf::numFds, C2HandleBuf::numInts, {}};

// static
bool C2HandleBuf::IsValid(const C2Handle* const o) {
    if (!o || memcmp(o, &cHeader, sizeof(cHeader))) {
        return false;
    }
    const C2HandleBuf* other = static_cast<const C2HandleBuf*>(o);
    return other->mInts.mMagic == kMagic;
}

c2_status_t C2DmaBufAllocation::map(size_t offset, size_t size, C2MemoryUsage usage, C2Fence* fence,
                                    void** addr) {
    return map(offset, size, usage, fence, addr, ::mmap, ::munmap);
}

c2_status_t C2DmaBufAllocation::map(size_t offset, size_t size, C2MemoryUsage usage, C2Fence* fence,
                                    void** addr, C2LinearMapFn mapFn,
                                    C2LinearUnmapFn unmapFn, uint32_t mappingTag) {
    ScopedTrace trace(ATRACE_TAG, "C2Alloc::C2DmaBufAllocation::map");
    static const size_t kPageSize = getpagesize();
    static const int kMaxMappings = 8;
    (void)fence;  // TODO: wait for fence
    *addr = nullptr;

    if (size == 0) {
        return C2_BAD_VALUE;
    }

    size_t allocationCapacity = capacity();
    if (offset > allocationCapacity || size > allocationCapacity - offset) {
        return C2_BAD_VALUE;
    }

    Mutexed<std::list<Mapping>>::Locked mappings(mMappings);
    bool cachingEnabled = C2PlatformFeatures::IsLinearMappingReuseEnabled();

    if (cachingEnabled) {
        for (std::list<Mapping>::iterator it = mappings->begin(); it != mappings->end(); ++it) {
            if (it->mappingTag == mappingTag &&
                    it->offset <= offset && (offset - it->offset <= it->size) &&
                    (it->size - (offset - it->offset) >= size) &&
                    (it->usage.expected & usage.expected) == usage.expected) {
                it->refCount++;
                mappings->splice(mappings->begin(), *mappings, it);
                *addr = (uint8_t*)it->addr + (offset - it->offset);
                ALOGV("reusing dma-buf map: addr=%p size=%zu offset=%zu usage=%llx",
                        *addr, size, offset, (long long)usage.expected);
                return C2_OK;
            }
        }
    }

    constexpr size_t kHardCapMappings = 16;

    if (cachingEnabled) {
        // Use a while loop to continuously evict oldest mappings until cache size
        // drops back to kMaxMappings, handling cases where the cache temporarily
        // exceeded limits due to concurrent mapping usage.
        while (mappings->size() >= kMaxMappings) {
            std::list<Mapping>::iterator oldest = mappings->end();
            for (std::list<Mapping>::reverse_iterator it = mappings->rbegin();
                    it != mappings->rend(); ++it) {
                if (it->refCount == 0) {
                    oldest = std::next(it).base();
                    break;
                }
            }
            if (oldest != mappings->end()) {
                ALOGV("evicting dma-buf map: addr=%p size=%zu",
                        oldest->addr, oldest->size);
                C2LinearUnmapFn localUnmapFn = oldest->unmapFn;
                if (!localUnmapFn) {
                    localUnmapFn = ::munmap;
                }
                (void)localUnmapFn(oldest->addr, oldest->size);
                mappings->erase(oldest);
            } else {
                break;
            }
        }

        if (mappings->size() >= kHardCapMappings) {
            ALOGW("C2DmaBufAllocation::map: too many active mappings and none can be evicted!");
        }
    }

    int prot = PROT_NONE;
    int flags = MAP_SHARED;
    if (usage.expected & C2MemoryUsage::CPU_READ) {
        prot |= PROT_READ;
    }
    if (usage.expected & C2MemoryUsage::CPU_WRITE) {
        prot |= PROT_WRITE;
    }

    size_t alignmentBytes = offset % kPageSize;
    size_t mapOffset = offset - alignmentBytes;
    size_t mapSize = size + alignmentBytes;
    Mapping map =
            {nullptr, alignmentBytes, mapSize, mapOffset, usage, 1, unmapFn, mappingTag};

    c2_status_t err =
            mapInternal(mapSize, mapOffset, alignmentBytes, prot, flags, &(map.addr), addr, mapFn);
    if (map.addr) {
        mappings->push_front(map);
        ALOGV("new dma-buf map: addr=%p size=%zu offset=%zu usage=%llx",
              *addr, size, offset, (long long)usage.expected);
    }
    return err;
}

c2_status_t C2DmaBufAllocation::unmap(void* addr, size_t size, C2Fence* fence) {
    ScopedTrace trace(ATRACE_TAG, "C2Alloc::C2DmaBufAllocation::unmap");
    Mutexed<std::list<Mapping>>::Locked mappings(mMappings);
    bool cachingEnabled = C2PlatformFeatures::IsLinearMappingReuseEnabled();
    bool hasActiveMappings = false;
    for (std::list<Mapping>::iterator it = mappings->begin(); it != mappings->end(); ++it) {
        if (it->refCount > 0) {
            hasActiveMappings = true;
        }
        if (cachingEnabled) {
            // Caching Active: allow range-based checks for cache ref decrement.
            uint8_t *map_base = (uint8_t *)it->addr;
            uint8_t *map_end = map_base + it->size;
            uint8_t *req_base = (uint8_t *)addr;
            uint8_t *req_end = req_base + size;
            if (req_end >= req_base && req_base >= map_base && req_end <= map_end) {
                if (it->refCount <= 0) {
                    continue;
                }
                it->refCount--;
                mappings->splice(mappings->begin(), *mappings, it);
                if (fence) {
                    *fence = C2Fence();  // not using fences
                }
                ALOGV("dma-buf unmapped (refCount=%d): addr=%p size=%zu", it->refCount, addr, size);
                return C2_OK;
            }
        } else {
            // Caching Disabled: enforce Aligned Exact-Match to prevent unsafe munmap.
            uint8_t *aligned_addr = (uint8_t *)it->addr + it->alignmentBytes;
            size_t aligned_size = it->size - it->alignmentBytes;
            if (addr == aligned_addr && size == aligned_size) {
                C2LinearUnmapFn localUnmapFn = it->unmapFn;
                if (!localUnmapFn) {
                    localUnmapFn = ::munmap;
                }
                int err = localUnmapFn(it->addr, it->size);
                if (err != 0) {
                    ALOGD("unmap failed");
                    return c2_map_errno<EINVAL>(errno);
                }
                if (fence) {
                    *fence = C2Fence();
                }
                (void)mappings->erase(it);
                ALOGV("successfully unmapped: %d", mHandle.bufferFd());
                return C2_OK;
            }
        }
    }
    ALOGW("unmap failed to find specified map: addr=%p size=%zu", addr, size);
    if (!cachingEnabled) {
        return C2_BAD_VALUE;
    }
    return hasActiveMappings ? C2_BAD_VALUE : C2_NOT_FOUND;
}

c2_status_t C2DmaBufAllocation::status() const {
    return mInit;
}

C2Allocator::id_t C2DmaBufAllocation::getAllocatorId() const {
    return mId;
}

bool C2DmaBufAllocation::equals(const std::shared_ptr<C2LinearAllocation>& other) const {
    if (!other || other->getAllocatorId() != getAllocatorId()) {
        return false;
    }
    // get user handle to compare objects
    std::shared_ptr<C2DmaBufAllocation> otherAsBuf =
            std::static_pointer_cast<C2DmaBufAllocation>(other);
    return mHandle.bufferFd() == otherAsBuf->mHandle.bufferFd();
}

const C2Handle* C2DmaBufAllocation::handle() const {
    return &mHandle;
}

C2DmaBufAllocation::~C2DmaBufAllocation() {
    Mutexed<std::list<Mapping>>::Locked mappings(mMappings);
    if (!mappings->empty()) {
        for (const Mapping &map : *mappings) {
            C2LinearUnmapFn localUnmapFn = map.unmapFn;
            if (!localUnmapFn) {
                localUnmapFn = ::munmap;
            }
            if (map.refCount != 0) {
                ALOGD("Dangling mappings!");
            }
            int err = localUnmapFn(map.addr, map.size);
            if (err != 0) {
                ALOGD("munmap failed");
            }
        }
        mappings->clear();
    }
    if (mInit == C2_OK) {
        native_handle_close(&mHandle);
    }
}

C2DmaBufAllocation::C2DmaBufAllocation(size_t allocSize, size_t capacity,
                                       C2String heap_name, unsigned flags, C2Allocator::id_t id)
    : C2LinearAllocation(capacity), mHandle(-1, 0) {
    int bufferFd = -1;
    int ret = 0;

    bufferFd = getBufferAllocator().Alloc(heap_name, allocSize, flags);
    if (bufferFd < 0) {
        ret = bufferFd;
    }

    // this may be a non-working handle if bufferFd is negative
    mHandle = C2HandleBuf(bufferFd, capacity);
    mId = id;
    mInit = c2_status_t(c2_map_errno<ENOMEM, EACCES, EINVAL>(ret));
}

C2DmaBufAllocation::C2DmaBufAllocation(size_t size, int shareFd, C2Allocator::id_t id)
    : C2LinearAllocation(size), mHandle(-1, 0) {
    mHandle = C2HandleBuf(shareFd, size);
    mId = id;
    mInit = c2_status_t(c2_map_errno<ENOMEM, EACCES, EINVAL>(0));
}

c2_status_t C2DmaBufAllocation::mapInternal(size_t mapSize, size_t mapOffset,
                                            size_t alignmentBytes, int prot, int flags,
                                            void** base, void** addr,
                                            C2LinearMapFn mapFn) {
    c2_status_t err = C2_OK;
    if (!mapFn) {
        mapFn = ::mmap;
    }
    *base = mapFn(nullptr, mapSize, prot, flags, mHandle.bufferFd(), mapOffset);
    ALOGV("mmap(size = %zu, prot = %d, flags = %d, mapFd = %d, offset = %zu) "
          "returned (%d)",
          mapSize, prot, flags, mHandle.bufferFd(), mapOffset, errno);
    if (*base == MAP_FAILED) {
        *base = *addr = nullptr;
        err = c2_map_errno<EINVAL>(errno);
    } else {
        *addr = (uint8_t*)*base + alignmentBytes;
    }
    return err;
}

/* =========================== DMABUF ALLOCATOR =========================== */
C2DmaBufAllocator::C2DmaBufAllocator(id_t id) : mInit(C2_OK) {
    C2MemoryUsage minUsage = {0, 0};
    C2MemoryUsage maxUsage = {C2MemoryUsage::CPU_READ, C2MemoryUsage::CPU_WRITE};
    Traits traits = {"android.allocator.dmabuf", id, LINEAR, minUsage, maxUsage};
    mTraits = std::make_shared<Traits>(traits);
}

C2Allocator::id_t C2DmaBufAllocator::getId() const {
    std::lock_guard<std::mutex> lock(mUsageMapperLock);
    return mTraits->id;
}

C2String C2DmaBufAllocator::getName() const {
    std::lock_guard<std::mutex> lock(mUsageMapperLock);
    return mTraits->name;
}

std::shared_ptr<const C2Allocator::Traits> C2DmaBufAllocator::getTraits() const {
    std::lock_guard<std::mutex> lock(mUsageMapperLock);
    return mTraits;
}

void C2DmaBufAllocator::setUsageMapper(const UsageMapperFn& mapper __unused, uint64_t minUsage,
                                       uint64_t maxUsage, uint64_t blockSize) {
    std::lock_guard<std::mutex> lock(mUsageMapperLock);
    mUsageMapperCache.clear();
    mUsageMapperLru.clear();
    mUsageMapper = mapper;
    Traits traits = {mTraits->name, mTraits->id, LINEAR, C2MemoryUsage(minUsage),
                     C2MemoryUsage(maxUsage)};
    mTraits = std::make_shared<Traits>(traits);
    mBlockSize = blockSize;
}

std::size_t C2DmaBufAllocator::MapperKeyHash::operator()(const MapperKey& k) const {
    return std::hash<uint64_t>{}(k.first) ^ std::hash<size_t>{}(k.second);
}

c2_status_t C2DmaBufAllocator::mapUsage(C2MemoryUsage usage, size_t capacity, C2String* heap_name,
                                        unsigned* flags) {
    std::lock_guard<std::mutex> lock(mUsageMapperLock);
    c2_status_t res = C2_OK;
    // align capacity
    capacity = (capacity + mBlockSize - 1) & ~(mBlockSize - 1);
    MapperKey key = std::make_pair(usage.expected, capacity);
    auto entry = mUsageMapperCache.find(key);
    if (entry == mUsageMapperCache.end()) {
        if (mUsageMapper) {
            res = mUsageMapper(usage, capacity, heap_name, flags);
        } else {
            if (C2DmaBufAllocator::system_uncached_supported() &&
                !(usage.expected & (C2MemoryUsage::CPU_READ | C2MemoryUsage::CPU_WRITE)))
                *heap_name = "system-uncached";
            else
                *heap_name = "system";
            *flags = 0;
            res = C2_NO_INIT;
        }
        // add usage to cache
        MapperValue value = std::make_tuple(*heap_name, *flags, res);
        mUsageMapperLru.emplace_front(key, value);
        mUsageMapperCache.emplace(std::make_pair(key, mUsageMapperLru.begin()));
        if (mUsageMapperCache.size() > USAGE_LRU_CACHE_SIZE) {
            // remove LRU entry
            MapperKey lruKey = mUsageMapperLru.front().first;
            mUsageMapperCache.erase(lruKey);
            mUsageMapperLru.pop_back();
        }
    } else {
        // move entry to MRU
        mUsageMapperLru.splice(mUsageMapperLru.begin(), mUsageMapperLru, entry->second);
        const MapperValue& value = entry->second->second;
        std::tie(*heap_name, *flags, res) = value;
    }
    return res;
}

c2_status_t C2DmaBufAllocator::newLinearAllocation(
        uint32_t capacity, C2MemoryUsage usage, std::shared_ptr<C2LinearAllocation>* allocation) {
    if (allocation == nullptr) {
        return C2_BAD_VALUE;
    }

    allocation->reset();
    if (mInit != C2_OK) {
        return mInit;
    }

    C2String heap_name;
    unsigned flags = 0;
    c2_status_t ret = mapUsage(usage, capacity, &heap_name, &flags);
    if (ret && ret != C2_NO_INIT) {
        return ret;
    }

    // TODO: should we pad before mapping usage?

    // NOTE: read this property directly from the property as this code has to run on
    // Android Q, but the sysprop was only introduced in Android S.
    static size_t sPadding =
        base::GetUintProperty("media.c2.dmabuf.padding", (uint32_t)0, MAX_PADDING);
    if (sPadding > SIZE_MAX - capacity) {
        // size would overflow
        ALOGD("dmabuf_alloc: size #%x cannot accommodate padding #%zx", capacity, sPadding);
        return C2_NO_MEMORY;
    }

    size_t allocSize = (size_t)capacity + sPadding;
    // TODO: should we align allocation size to mBlockSize to reflect the true allocation size?
    std::shared_ptr<C2DmaBufAllocation> alloc = std::make_shared<C2DmaBufAllocation>(
            allocSize, allocSize - sPadding, heap_name, flags, getId());
    ret = alloc->status();
    if (ret == C2_OK) {
        *allocation = alloc;
    }
    return ret;
}

c2_status_t C2DmaBufAllocator::priorLinearAllocation(
        const C2Handle* handle, std::shared_ptr<C2LinearAllocation>* allocation) {
    ScopedTrace trace(ATRACE_TAG, "C2Alloc::C2DmaBufAllocation::priorLinearAllocation");
    *allocation = nullptr;
    if (mInit != C2_OK) {
        return mInit;
    }

    if (!C2HandleBuf::IsValid(handle)) {
        return C2_BAD_VALUE;
    }

    // TODO: get capacity and validate it
    const C2HandleBuf* h = static_cast<const C2HandleBuf*>(handle);
    std::shared_ptr<C2DmaBufAllocation> alloc =
            std::make_shared<C2DmaBufAllocation>(h->size(), h->bufferFd(), getId());
    c2_status_t ret = alloc->status();
    if (ret == C2_OK) {
        *allocation = alloc;
        native_handle_delete(
                const_cast<native_handle_t*>(reinterpret_cast<const native_handle_t*>(handle)));
    }
    return ret;
}

// static
bool C2DmaBufAllocator::CheckHandle(const C2Handle* const o) {
    return C2HandleBuf::IsValid(o);
}

// static
c2_status_t MapDmaBufAllocation(
        const std::shared_ptr<C2LinearAllocation> &allocation,
        size_t offset, size_t size, C2MemoryUsage usage, C2Fence* fence, void** addr,
        uint32_t mappingTag) {
    if (!allocation || !C2DmaBufAllocator::CheckHandle(allocation->handle())) {
        return C2_BAD_VALUE;
    }
    std::shared_ptr<C2DmaBufAllocation> alloc =
        static_pointer_cast<C2DmaBufAllocation>(allocation);

    C2LinearMapFn mapFn = nullptr;
    C2LinearUnmapFn unmapFn = nullptr;

    if (mappingTag != 0) {
        C2LinearBufferMapperRegistry::MappingRoutines routines;
        if (C2LinearBufferMapperRegistry::GetInstance()
                .GetMappingRoutines(mappingTag, &routines)) {
            mapFn = routines.mapFn;
            unmapFn = routines.unmapFn;
        } else {
            ALOGE("Requested mapping tag %u not found in registry!", mappingTag);
            return C2_BAD_VALUE;
        }
    }

    return alloc->map(offset, size, usage, fence, addr, mapFn, unmapFn, mappingTag);
}

}  // namespace android
