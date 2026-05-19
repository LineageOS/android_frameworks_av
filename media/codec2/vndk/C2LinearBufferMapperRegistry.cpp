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

#include <C2LinearBufferMapperRegistry.h>
#include <android-base/no_destructor.h>

namespace android {

// Thread-safe static Singleton instance retriever (C++11 guarantees dynamic allocation safety).
C2LinearBufferMapperRegistry& C2LinearBufferMapperRegistry::GetInstance() {
    static android::base::NoDestructor<C2LinearBufferMapperRegistry> instance;
    return *instance;
}

// Thread-safe member implementations.
uint32_t C2LinearBufferMapperRegistry::RegisterMappingRoutines(
        C2LinearMapFn mapFn, C2LinearUnmapFn unmapFn) {
    std::lock_guard<std::mutex> lock(mMutex);
    uint32_t tag = mNextTagId++;
    mRegistry[tag] = {mapFn, unmapFn};
    return tag;
}

bool C2LinearBufferMapperRegistry::GetMappingRoutines(uint32_t tag, MappingRoutines* routines) {
    std::lock_guard<std::mutex> lock(mMutex);
    auto it = mRegistry.find(tag);
    if (it != mRegistry.end()) {
        *routines = it->second;
        return true;
    }
    return false;
}

bool C2LinearBufferMapperRegistry::UnregisterMappingRoutines(uint32_t tag) {
    std::lock_guard<std::mutex> lock(mMutex);
    return mRegistry.erase(tag) > 0;
}

} // namespace android
