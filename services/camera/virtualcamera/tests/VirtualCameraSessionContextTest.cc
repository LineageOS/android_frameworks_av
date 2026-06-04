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

#include <map>
#include <memory>

#include "VirtualCameraSessionContext.h"
#include "aidl/android/hardware/camera/device/Stream.h"
#include "util/EglDisplayContext.h"

namespace android {
namespace companion {
namespace virtualcamera {
namespace {

using ::testing::Eq;
using ::testing::IsNull;
using ::testing::NotNull;

class VirtualCameraSessionContextTest : public ::testing::Test {
 public:
  void SetUp() override {
    ASSERT_TRUE(mEglDisplayContext.isInitialized());
    ASSERT_TRUE(mEglDisplayContext.makeCurrent());
  }

 protected:
  EglDisplayContext mEglDisplayContext;
};

TEST_F(VirtualCameraSessionContextTest,
       InvalidateFramebufferCaches_MultiInputEnabled) {
  VirtualCameraSessionContext context(true /* isMultiInputStreamEnabled */);

  // Map output stream 1 -> input stream 10
  // Map output stream 2 -> input stream 20
  context.updateOpenStreams({{1, 10}, {2, 20}});

  // Create YUV framebuffers for output stream 1 and 2
  auto fb1 = context.fetchOrCreateYuvFramebuffer(
      mEglDisplayContext.getEglDisplay(), 1, 640, 480);
  if (fb1 == nullptr) {
    GTEST_SKIP() << "YUV hardware buffer allocation with GPU_FRAMEBUFFER usage "
                    "not supported on this device";
  }
  auto fb2 = context.fetchOrCreateYuvFramebuffer(
      mEglDisplayContext.getEglDisplay(), 2, 640, 480);

  ASSERT_THAT(fb1, NotNull());
  ASSERT_THAT(fb2, NotNull());

  // Invalidate cache for output stream 1
  context.invalidateEglFramebufferCaches({1});

  // Fetch again. For stream 1, a new framebuffer should be created.
  // For stream 2, the cached framebuffer should be returned.
  auto newFb1 = context.fetchOrCreateYuvFramebuffer(
      mEglDisplayContext.getEglDisplay(), 1, 640, 480);
  auto newFb2 = context.fetchOrCreateYuvFramebuffer(
      mEglDisplayContext.getEglDisplay(), 2, 640, 480);

  EXPECT_NE(fb1.get(), newFb1.get());
  EXPECT_EQ(fb2.get(), newFb2.get());
}

TEST_F(VirtualCameraSessionContextTest,
       InvalidateFramebufferCaches_MultiInputDisabled) {
  VirtualCameraSessionContext context(false /* isMultiInputStreamEnabled */);

  // Map output stream 1 -> input stream 10
  // Map output stream 2 -> input stream 20
  context.updateOpenStreams({{1, 10}, {2, 20}});

  // Create YUV framebuffers for output stream 1 and 2
  auto fb1 = context.fetchOrCreateYuvFramebuffer(
      mEglDisplayContext.getEglDisplay(), 1, 640, 480);
  if (fb1 == nullptr) {
    GTEST_SKIP() << "YUV hardware buffer allocation with GPU_FRAMEBUFFER usage "
                    "not supported on this device";
  }
  auto fb2 = context.fetchOrCreateYuvFramebuffer(
      mEglDisplayContext.getEglDisplay(), 2, 640, 480);

  ASSERT_THAT(fb1, NotNull());
  ASSERT_THAT(fb2, NotNull());

  // Invalidate cache for output stream 1
  context.invalidateEglFramebufferCaches({1});

  // Since multi-input is disabled, ALL caches should be invalidated regardless
  // of inputStreamId.
  auto newFb1 = context.fetchOrCreateYuvFramebuffer(
      mEglDisplayContext.getEglDisplay(), 1, 640, 480);
  auto newFb2 = context.fetchOrCreateYuvFramebuffer(
      mEglDisplayContext.getEglDisplay(), 2, 640, 480);

  EXPECT_NE(fb1.get(), newFb1.get());
  EXPECT_NE(fb2.get(), newFb2.get());
}

}  // namespace
}  // namespace virtualcamera
}  // namespace companion
}  // namespace android
