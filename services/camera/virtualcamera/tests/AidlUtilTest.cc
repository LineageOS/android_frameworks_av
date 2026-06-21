/*
 * Copyright (C) 2023 The Android Open Source Project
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

#include "aidl/android/companion/virtualcamera/VirtualCameraMetadata.h"
#include "aidl/android/hardware/camera/device/CameraMetadata.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "util/AidlUtil.h"
#include "util/MetadataUtil.h"

namespace android {
namespace companion {
namespace virtualcamera {
namespace {

constexpr float kFocalLength = 2.1f;

using ::aidl::android::companion::virtualcamera::VirtualCameraMetadata;
using ::aidl::android::hardware::camera::device::CameraMetadata;
using ::testing::Eq;

class AidlUtilTest : public ::testing::Test {
 public:
  void SetUp() override {
  }
};

TEST_F(AidlUtilTest, DeviceToVirtualAndBackSuccessful) {
  CameraMetadata deviceMetadata;
  CameraMetadata recreatedDeviceMetadata;
  VirtualCameraMetadata virtualCameraMetadata;

  deviceMetadata = *(MetadataBuilder()
                         .setFlashAvailable(true)
                         .setFocalLength(kFocalLength)
                         .build());

  EXPECT_THAT(convertDeviceToVirtualCameraMetadata(deviceMetadata,
                                                   virtualCameraMetadata),
              OK);
  EXPECT_THAT(convertVirtualToDeviceCameraMetadata(virtualCameraMetadata,
                                                   recreatedDeviceMetadata),
              OK);

  EXPECT_THAT(deviceMetadata, Eq(recreatedDeviceMetadata));
}

TEST_F(AidlUtilTest, SetAndGetJpegGpsCoordinates) {
  GpsCoordinates gps{.latitude = 37.7749,
                     .longitude = -122.4194,
                     .altitude = 15.0,
                     .timestamp = 1600000000,
                     .provider = "GPS"};

  CameraMetadata deviceMetadata = *(MetadataBuilder()
                                        .setJpegGpsCoordinates(gps)
                                        .build());

  std::optional<GpsCoordinates> parsedGps = getGpsCoordinates(deviceMetadata);
  ASSERT_TRUE(parsedGps.has_value());
  EXPECT_DOUBLE_EQ(parsedGps->latitude, gps.latitude);
  EXPECT_DOUBLE_EQ(parsedGps->longitude, gps.longitude);
  EXPECT_DOUBLE_EQ(parsedGps->altitude, gps.altitude);
  EXPECT_EQ(parsedGps->timestamp, gps.timestamp);
  EXPECT_EQ(parsedGps->provider, gps.provider);
}

TEST_F(AidlUtilTest, SetAndGetJpegOrientation) {
  CameraMetadata deviceMetadata = *(MetadataBuilder()
                                        .setJpegOrientation(90)
                                        .build());

  EXPECT_EQ(getJpegOrientation(deviceMetadata), 90);
}

}  // namespace
}  // namespace virtualcamera
}  // namespace companion
}  // namespace android
