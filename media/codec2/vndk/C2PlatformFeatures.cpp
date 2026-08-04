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

#include <C2PlatformFeatures.h>
#include <android-base/properties.h>
#include <android_media_codec.h>

namespace android {

bool C2PlatformFeatures::IsLinearMappingReuseEnabled() {
    static const bool flagEnabled = ::android::media::codec::reuse_linear_mapping();
    if (!flagEnabled) {
        return false;
    }

    static const int32_t propertyOverride =
        ::android::base::GetIntProperty("debug.codec2.reuse_linear_mapping", -1);
    if (propertyOverride == 1) {
        return true;
    } else if (propertyOverride == 0) {
        return false;
    }

    static const int32_t kVendorApiLevel =
        ::android::base::GetIntProperty<int32_t>("ro.vendor.api_level", 0);

    static const bool defaultState =
        (kVendorApiLevel >= 202604 || (kVendorApiLevel >= 36 && kVendorApiLevel < 200000));

    return defaultState;
}

} // namespace android
