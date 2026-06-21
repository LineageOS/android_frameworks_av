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

#include "VirtualCameraVendorTags.h"

#include <system/camera_metadata.h>

namespace android {
namespace companion {
namespace virtualcamera {

namespace {

// Returns the number of custom vendor tags supported by the virtual camera.
int get_tag_count([[maybe_unused]] const vendor_tag_ops_t* v) {
  // We only support a single custom vendor tag for the configuration blob.
  return 1;
}

// Populates the provided tag array with all supported custom vendor tags.
void get_all_tags([[maybe_unused]] const vendor_tag_ops_t* v,
                  uint32_t* tag_array) {
  if (tag_array == nullptr) {
    return;
  }
  tag_array[0] = kCustomBlobVendorTag;
}

// Returns the section name for the custom vendor tag.
const char* get_section_name([[maybe_unused]] const vendor_tag_ops_t* v,
                             uint32_t tag) {
  if (tag == kCustomBlobVendorTag) {
    return kVirtualCameraSectionName;
  }
  return nullptr;
}

// Returns the tag name for the custom vendor tag.
const char* get_tag_name([[maybe_unused]] const vendor_tag_ops_t* v,
                         uint32_t tag) {
  if (tag == kCustomBlobVendorTag) {
    return kCustomBlobTagName;
  }
  return nullptr;
}

// Returns the type for the custom vendor tag.
int get_tag_type([[maybe_unused]] const vendor_tag_ops_t* v, uint32_t tag) {
  if (tag == kCustomBlobVendorTag) {
    return TYPE_BYTE;
  }
  // Expected to return -1 by the Android camera framework when
  // encountering an unknown tag.
  return -1;
}

}  // namespace

// Operations structure registered with the camera metadata framework to define
// virtual camera specific custom vendor tags.
const vendor_tag_ops_t kVirtualCameraVendorTagOps = {
    .get_tag_count = get_tag_count,
    .get_all_tags = get_all_tags,
    .get_section_name = get_section_name,
    .get_tag_name = get_tag_name,
    .get_tag_type = get_tag_type,
    .reserved = {nullptr},
};

}  // namespace virtualcamera
}  // namespace companion
}  // namespace android
