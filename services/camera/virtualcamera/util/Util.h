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

#ifndef ANDROID_COMPANION_VIRTUALCAMERA_UTIL_H
#define ANDROID_COMPANION_VIRTUALCAMERA_UTIL_H

#include <cmath>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>

#include "aidl/android/companion/virtualcamera/Format.h"
#include "aidl/android/companion/virtualcamera/SupportedStreamConfiguration.h"
#include "aidl/android/hardware/camera/common/Status.h"
#include "aidl/android/hardware/camera/device/Stream.h"
#include "aidl/android/hardware/camera/device/StreamBuffer.h"
#include "android/binder_auto_utils.h"
#include "android/hardware_buffer.h"
#include "system/graphics.h"
#include "ui/Fence.h"

namespace android {
namespace companion {
namespace virtualcamera {

// The default format required for the input Surface provided to the Virtual Camera owner.
constexpr int kDefaultInputSurfaceFormat = AHARDWAREBUFFER_FORMAT_Y8Cb8Cr8_420;

// Usage flags for buffers that the GPU will render into.
constexpr int kGpuFramebufferUsage = AHARDWAREBUFFER_USAGE_GPU_FRAMEBUFFER |
                                     AHARDWAREBUFFER_USAGE_CPU_READ_OFTEN |
                                     AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN;

// Usage flags for buffers that are only written/read by the CPU.
constexpr int kCpuOnlyBufferUsage = AHARDWAREBUFFER_USAGE_CPU_READ_OFTEN |
                                    AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN;

// Allocate shared AHardwareBuffer with given dimensions and format.
std::shared_ptr<AHardwareBuffer> allocateHardwareBuffer(
    int width, int height, uint32_t format, uint64_t usage);

// RAII utility class to safely lock AHardwareBuffer and obtain android_ycbcr
// structure describing YUV plane layout.
//
// Access to the buffer is locked immediatelly afer construction.
class YCbCrLockGuard {
 public:
  YCbCrLockGuard(std::shared_ptr<AHardwareBuffer> hwBuffer, uint32_t usageFlags,
                 sp<Fence> fence = nullptr);
  YCbCrLockGuard(YCbCrLockGuard&& other) = default;
  ~YCbCrLockGuard();

  // Returns OK if the buffer is successfully locked.
  status_t getStatus() const;

  // Dereferencing instance of this guard returns android_ycbcr structure
  // describing the layout.
  // Caller needs to check whether the buffer was successfully locked
  // before dereferencing.
  const android_ycbcr& operator*() const;

  // Disable copy.
  YCbCrLockGuard(const YCbCrLockGuard&) = delete;
  YCbCrLockGuard& operator=(const YCbCrLockGuard&) = delete;

 private:
  std::shared_ptr<AHardwareBuffer> mHwBuffer;
  android_ycbcr mYCbCr = {};
  status_t mLockStatus = DEAD_OBJECT;
};

// RAII utility class to safely lock AHardwareBuffer and obtain
// AHardwareBuffer_Planes (Suitable for interacting with RGBA / BLOB buffers.
//
// Access to the buffer is locked immediatelly afer construction.
class PlanesLockGuard {
 public:
  PlanesLockGuard(std::shared_ptr<AHardwareBuffer> hwBuffer,
                  uint64_t usageFlags, sp<Fence> fence = nullptr);
  PlanesLockGuard(PlanesLockGuard&& other) = default;
  ~PlanesLockGuard();

  // Returns OK if the buffer is successfully locked.
  status_t getStatus() const;

  // Dereferencing instance of this guard returns AHardwareBuffer_Planes
  // structure describing the layout.
  //
  // Caller needs to check whether the buffer was successfully locked
  // before dereferencing.
  const AHardwareBuffer_Planes& operator*() const;

  // Disable copy.
  PlanesLockGuard(const PlanesLockGuard&) = delete;
  PlanesLockGuard& operator=(const PlanesLockGuard&) = delete;

 private:
  std::shared_ptr<AHardwareBuffer> mHwBuffer;
  AHardwareBuffer_Planes mPlanes;
  status_t mLockStatus = DEAD_OBJECT;
};

// Template for easily making simple deleters. Used to make the right deleter
// type for the unique_ptr aliases, e.g. ScopedAImageReader
template <typename T, void (*Deleter)(T*)>
struct CustomDeleter {
  void operator()(T* ptr) const {
    if (ptr != nullptr) {
      (*Deleter)(ptr);
    }
  }
};

// Converts camera AIDL status to ndk::ScopedAStatus
inline ndk::ScopedAStatus cameraStatus(
    const ::aidl::android::hardware::camera::common::Status status) {
  return ndk::ScopedAStatus::fromServiceSpecificErrorWithMessage(
      static_cast<int32_t>(status), toString(status).c_str());
}

// Import Fence from AIDL NativeHandle.
//
// If the handle can't be used to construct Fence (is empty or doesn't contain
// only single fd) this function will return Fence instance in invalid state.
sp<Fence> importFence(
    const ::aidl::android::hardware::common::NativeHandle& handle);

// Returns true if specified pixel format is supported for virtual camera input.
bool isImageFormatSupportedForInput(
    ::aidl::android::companion::virtualcamera::Format format);

// Returns true if specified format is supported for virtual camera input.
bool isFormatSupportedForInput(
    int width, int height,
    ::aidl::android::companion::virtualcamera::Format format, int maxFps);

// Returns true if specified format represents a BLOB type
bool isBlobFormat(::aidl::android::companion::virtualcamera::Format format);

// Returns true if specified HAL stream is HEIC
bool isHeicStreamConfig(
    const ::aidl::android::hardware::camera::device::Stream& stream);

// Returns true if specified HAL stream a supported BLOB type
bool isBlobStreamConfig(
    const ::aidl::android::hardware::camera::device::Stream& stream);

// Returns true if the HAL stream and the internal stream config represent
// matching BLOB types
bool areMatchingBlobTypes(
    const ::aidl::android::hardware::camera::device::Stream& halStream,
    const ::aidl::android::companion::virtualcamera::SupportedStreamConfiguration&
        internalStreamConfig);

// Returns true if the HAL stream and the internal stream config represent
// matching BLOB types
bool areMatchingBlobTypes(
    const ::aidl::android::hardware::camera::device::Stream& a,
    const ::aidl::android::hardware::camera::device::Stream& b);

// Returns true if the HAL stream and the internal stream config represent
// matching BLOB types
bool areMatchingBlobTypes(
    const ::aidl::android::companion::virtualcamera::Format a,
    const ::aidl::android::companion::virtualcamera::Format b);

// Returns true if both formats represent BLOB types and they match
bool areDifferentBlobTypes(
    const ::aidl::android::companion::virtualcamera::Format a,
    const ::aidl::android::companion::virtualcamera::Format b);

// Representation of resolution / size.
struct Resolution {
  Resolution() = default;
  Resolution(const int w, const int h) : width(w), height(h) {
  }

  // Order by increasing pixel count, and by width for same pixel count.
  bool operator<(const Resolution& other) const {
    const int pixCount = width * height;
    const int otherPixCount = other.width * other.height;
    return pixCount == otherPixCount ? width < other.width
                                     : pixCount < otherPixCount;
  }

  bool operator<=(const Resolution& other) const {
    return *this == other || *this < other;
  }

  bool operator==(const Resolution& other) const {
    return width == other.width && height == other.height;
  }

  int width = 0;
  int height = 0;
};

struct FpsRange {
  int32_t minFps;
  int32_t maxFps;

  bool operator<(const FpsRange& other) const {
    return maxFps == other.maxFps ? minFps < other.minFps
                                  : maxFps < other.maxFps;
  }
};

struct GpsCoordinates {
  // Represented by a double[] in metadata with index 0 for
  // latitude and index 1 for longitude, 2 for altitude.
  double_t latitude;
  double_t longitude;
  double_t altitude;
  std::optional<int64_t> timestamp;
  std::string provider;
};

inline bool isApproximatellySameAspectRatio(const Resolution r1,
                                            const Resolution r2) {
  static constexpr float kAspectRatioEpsilon = 0.05;
  float aspectRatio1 =
      static_cast<float>(r1.width) / static_cast<float>(r1.height);
  float aspectRatio2 =
      static_cast<float>(r2.width) / static_cast<float>(r2.height);

  return std::abs(aspectRatio1 - aspectRatio2) < kAspectRatioEpsilon;
}

std::ostream& operator<<(std::ostream& os, const Resolution& resolution);

}  // namespace virtualcamera
}  // namespace companion
}  // namespace android

#endif  // ANDROID_COMPANION_VIRTUALCAMERA_UTIL_H
