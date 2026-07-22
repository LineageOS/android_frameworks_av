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

#define LOG_TAG "Camera3OutputStreamTest"

#include <android/hardware_buffer.h>
#include <com_android_internal_camera_flags.h>
#include <flag_macros.h>
#include <gui/BufferItemConsumer.h>
#include <gui/Surface.h>
#include <gtest/gtest.h>

#include "../device3/Camera3Device.h"
#include "../device3/Camera3OutputStream.h"
#include "../device3/StatusTracker.h"

using namespace android;
using namespace android::camera3;

namespace flags = com::android::internal::camera::flags;

namespace {

static constexpr uint32_t kWidth = 640;
static constexpr uint32_t kHeight = 480;
static constexpr int kFormat = HAL_PIXEL_FORMAT_YCBCR_420_888;
static constexpr android_dataspace kDataSpace = HAL_DATASPACE_V0_SRGB;
static constexpr uint32_t kMaxBuffers = 3;

class Camera3OutputStreamTest : public testing::Test {
  protected:
    void SetUp() override {}
    void TearDown() override {}

    std::tuple<sp<BufferItemConsumer>, sp<Surface>> createConsumerAndSurface() {
        return BufferItemConsumer::create(AHARDWAREBUFFER_USAGE_CAMERA_READ);
    }

    sp<Camera3OutputStream> createOutputStream(sp<Surface> consumer, int id = 0) {
        return sp<Camera3OutputStream>::make(
                id, consumer, kWidth, kHeight, kFormat, kDataSpace,
                CAMERA_STREAM_ROTATION_0, /*timestampOffset*/ 0,
                /*physicalCameraId*/ "", /*sensorPixelModesUsed*/ std::unordered_set<int32_t>{},
                IPCTransport::AIDL);
    }

    status_t configureStream(sp<Camera3OutputStream>& stream) {
        if (stream->startConfiguration() == nullptr) {
            return UNKNOWN_ERROR;
        }
        stream->setTransform(0);
        stream->asHalStream()->max_buffers = kMaxBuffers;
        return stream->finishConfiguration();
    }
};

TEST_F_WITH_FLAGS(Camera3OutputStreamTest,
                   UpdateStream_AddSurfaceToDeferredStream,
                   REQUIRES_FLAGS_ENABLED(
                           ACONFIG_FLAG(flags, seamless_transitions))) {
    sp<Camera3OutputStream> stream = sp<Camera3OutputStream>::make(
            /*id*/ 0, kWidth, kHeight, kFormat,
            AHARDWAREBUFFER_USAGE_CAMERA_READ, kDataSpace,
            CAMERA_STREAM_ROTATION_0, /*timestampOffset*/ 0,
            /*physicalCameraId*/ "", /*sensorPixelModesUsed*/ std::unordered_set<int32_t>{},
            IPCTransport::HIDL);

    EXPECT_TRUE(stream->isConsumerConfigurationDeferred(0));

    auto [consumer, surface] = createConsumerAndSurface();
    std::vector<SurfaceHolder> outputSurfaces;
    outputSurfaces.push_back({surface, OutputConfiguration::MIRROR_MODE_AUTO});
    std::vector<OutputStreamInfo> outputInfo;
    std::vector<size_t> removedSurfaceIds;
    KeyedVector<sp<Surface>, size_t> outputMap;

    ASSERT_NE(nullptr, stream->startConfiguration());
    stream->asHalStream()->max_buffers = kMaxBuffers;
    wp<Camera3Device> stubDevice;
    sp<StatusTracker> statusTracker = sp<StatusTracker>::make(stubDevice);
    stream->setStatusTracker(statusTracker);

    status_t res = stream->updateStream(outputSurfaces, outputInfo, removedSurfaceIds, &outputMap);
    EXPECT_EQ(OK, res);
    EXPECT_EQ(1u, outputMap.size());
    EXPECT_EQ(surface, outputMap.keyAt(0));
    EXPECT_EQ(0u, outputMap.valueAt(0));
}

} // namespace
