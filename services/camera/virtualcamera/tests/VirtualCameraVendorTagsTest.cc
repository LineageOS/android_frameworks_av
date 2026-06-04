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

#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <system/camera_metadata.h>

#include "util/VirtualCameraVendorTags.h"

namespace android {
namespace companion {
namespace virtualcamera {
namespace {

using ::testing::IsNull;
using ::testing::NotNull;
using ::testing::StrEq;

constexpr uint32_t kInvalidVendorTag = kCustomBlobVendorTag + 5;

TEST(VirtualCameraVendorTagsTest, GetTagCountReturnsOne) {
  EXPECT_EQ(
      kVirtualCameraVendorTagOps.get_tag_count(&kVirtualCameraVendorTagOps), 1);
}

TEST(VirtualCameraVendorTagsTest, GetAllTagsPopulatesCorrectTagId) {
  uint32_t tagArray[1] = {0};
  kVirtualCameraVendorTagOps.get_all_tags(&kVirtualCameraVendorTagOps, tagArray);
  EXPECT_EQ(tagArray[0], kCustomBlobVendorTag);
}

TEST(VirtualCameraVendorTagsTest, GetAllTagsNullPointerSafelyHandled) {
  // Should not crash when nullptr is passed for tag array.
  kVirtualCameraVendorTagOps.get_all_tags(&kVirtualCameraVendorTagOps, nullptr);
}

TEST(VirtualCameraVendorTagsTest, GetSectionNameReturnsExpectedSections) {
  EXPECT_THAT(kVirtualCameraVendorTagOps.get_section_name(
                  &kVirtualCameraVendorTagOps, kCustomBlobVendorTag),
              StrEq(kVirtualCameraSectionName));
  EXPECT_THAT(kVirtualCameraVendorTagOps.get_section_name(
                  &kVirtualCameraVendorTagOps, 0),
              IsNull());
  EXPECT_THAT(kVirtualCameraVendorTagOps.get_section_name(
                  &kVirtualCameraVendorTagOps, kInvalidVendorTag),
              IsNull());
}

TEST(VirtualCameraVendorTagsTest, GetTagNameReturnsExpectedNames) {
  EXPECT_THAT(kVirtualCameraVendorTagOps.get_tag_name(
                  &kVirtualCameraVendorTagOps, kCustomBlobVendorTag),
              StrEq(kCustomBlobTagName));
  EXPECT_THAT(
      kVirtualCameraVendorTagOps.get_tag_name(&kVirtualCameraVendorTagOps, 0),
      IsNull());
  EXPECT_THAT(kVirtualCameraVendorTagOps.get_tag_name(
                  &kVirtualCameraVendorTagOps, kInvalidVendorTag),
              IsNull());
}

TEST(VirtualCameraVendorTagsTest, GetTagTypeReturnsExpectedTypes) {
  EXPECT_EQ(kVirtualCameraVendorTagOps.get_tag_type(&kVirtualCameraVendorTagOps,
                                                    kCustomBlobVendorTag),
            TYPE_BYTE);
  EXPECT_EQ(
      kVirtualCameraVendorTagOps.get_tag_type(&kVirtualCameraVendorTagOps, 0),
      -1);
  EXPECT_EQ(kVirtualCameraVendorTagOps.get_tag_type(&kVirtualCameraVendorTagOps,
                                                    kInvalidVendorTag),
            -1);
}

}  // namespace
}  // namespace virtualcamera
}  // namespace companion
}  // namespace android
