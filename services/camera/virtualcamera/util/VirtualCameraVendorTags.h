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

#include <stdint.h>
#include <system/camera_vendor_tags.h>

namespace android {
namespace companion {
namespace virtualcamera {

// Vendor tag for passing an opaque custom configuration blob (serialized
// protobuf) from client applications to the Virtual Camera Owner.
constexpr uint32_t kCustomBlobVendorTag = CAMERA_METADATA_VENDOR_TAG_BOUNDARY;

// Section name for custom virtual camera vendor tags.
constexpr char kVirtualCameraSectionName[] = "com.android.virtualcamera";

// Tag name for the custom configuration blob.
constexpr char kCustomBlobTagName[] = "custom_configuration_blob";

// Vendor tag operations structure used by the camera metadata framework
// to query virtual camera custom vendor tag definitions and properties.
extern const vendor_tag_ops_t kVirtualCameraVendorTagOps;

}  // namespace virtualcamera
}  // namespace companion
}  // namespace android
