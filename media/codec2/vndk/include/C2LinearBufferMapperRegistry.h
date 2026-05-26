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

#include <C2AllocatorCommon.h>
#include <map>
#include <mutex>
#include <android-base/no_destructor.h>

namespace android {

/**
 * @brief Global registry for custom linear buffer mapping routines.
 *
 * This registry stores custom mapping callbacks for Ion/Gralloc allocations.
 * To prevent static destruction ordering risks during AOSP shared library unloads,
 * this class implements a safe Singleton pattern under static API wrappers.
 */
class C2LinearBufferMapperRegistry {
public:
    struct MappingRoutines {
        C2LinearMapFn mapFn;
        C2LinearUnmapFn unmapFn;
    };

    /**
     * @brief Registers custom mapping and unmapping routines.
     * @param mapFn Custom mapping callback function pointer.
     * @param unmapFn Custom unmapping callback function pointer.
     * @return Unique tag ID allocated for these routines.
     */
    uint32_t RegisterMappingRoutines(
            C2LinearMapFn mapFn, C2LinearUnmapFn unmapFn);

    /**
     * @brief Retrieves mapping routines registered under the specified tag.
     * @param tag Unique routines tag ID.
     * @param routines [Output] Struct populated with callbacks if found.
     * @return true if the tag exists in the registry; false otherwise.
     */
    bool GetMappingRoutines(uint32_t tag, MappingRoutines* routines);

    /**
     * @brief Unregisters custom mapping routines.
     * @param tag Unique routines tag ID to erase.
     * @return true if the routines were found and erased; false otherwise.
     */
    bool UnregisterMappingRoutines(uint32_t tag);

    // Thread-safe static Singleton instance retriever.
    static C2LinearBufferMapperRegistry& GetInstance();

private:
    friend class android::base::NoDestructor<C2LinearBufferMapperRegistry>;
    // Enforce private construction/destruction for Singleton lifecycle management.
    C2LinearBufferMapperRegistry() = default;
    ~C2LinearBufferMapperRegistry() = default;

    // Disable copy/move semantics to prevent instance duplication.
    C2LinearBufferMapperRegistry(const C2LinearBufferMapperRegistry&) = delete;
    C2LinearBufferMapperRegistry& operator=(const C2LinearBufferMapperRegistry&) = delete;

    // Thread-safe members managed inside the singleton object lifetime.
    std::mutex mMutex;
    uint32_t mNextTagId = 1;
    std::map<uint32_t, MappingRoutines> mRegistry;
};

} // namespace android
