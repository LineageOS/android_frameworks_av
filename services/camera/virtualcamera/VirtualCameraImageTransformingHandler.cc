/*
 * Copyright (C) 2025 The Android Open Source Project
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
// #define LOG_NDEBUG 0
#define LOG_TAG "VirtualCameraImageTransformingHandler"

#include "VirtualCameraImageTransformingHandler.h"

#include <android_companion_virtualdevice_flags.h>
#include <libyuv.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include "Exif.h"
#include "GLES/gl.h"
#include "VirtualCameraCaptureRequest.h"
#include "VirtualCameraSessionContext.h"
#include "aidl/android/hardware/camera/device/CameraBlob.h"
#include "aidl/android/hardware/camera/device/CameraBlobId.h"
#include "aidl/android/hardware/camera/device/CameraMetadata.h"
#include "android/binder_auto_utils.h"
#include "ui/Rect.h"
#include "util/EglDisplayContext.h"
#include "util/EglFramebuffer.h"
#include "util/EglProgram.h"
#include "util/EglSurfaceTexture.h"
#include "util/EglUtil.h"
#include "util/JpegUtil.h"
#include "util/Util.h"
#include "utils/Errors.h"

namespace android {
namespace companion {
namespace virtualcamera {

using ::aidl::android::hardware::camera::common::Status;
using ::aidl::android::hardware::camera::device::CameraBlob;
using ::aidl::android::hardware::camera::device::CameraBlobId;
using ::aidl::android::hardware::camera::device::CameraMetadata;
using ::aidl::android::hardware::camera::device::CaptureResult;
using ::aidl::android::hardware::camera::device::ErrorCode;
using ::aidl::android::hardware::camera::device::ErrorMsg;
using ::aidl::android::hardware::camera::device::Stream;
using ::aidl::android::hardware::camera::device::StreamBuffer;
using ::aidl::android::hardware::graphics::common::PixelFormat;
using ::android::hardware::camera::common::helper::ExifUtils;

namespace {

using namespace std::chrono_literals;

namespace flags = ::android::companion::virtualdevice::flags;

static constexpr std::chrono::milliseconds kAcquireFenceTimeout = 500ms;
static constexpr size_t kJpegThumbnailBufferSize = 32 * 1024;  // 32 KiB

bool isYuvFormat(const PixelFormat pixelFormat) {
  switch (static_cast<android_pixel_format_t>(pixelFormat)) {
    case HAL_PIXEL_FORMAT_YCBCR_422_I:
    case HAL_PIXEL_FORMAT_YCBCR_422_SP:
    case HAL_PIXEL_FORMAT_Y16:
    case HAL_PIXEL_FORMAT_YV12:
    case HAL_PIXEL_FORMAT_YCBCR_420_888:
      return true;
    default:
      return false;
  }
}

std::vector<uint8_t> createExif(
    Resolution imageSize, const CameraMetadata& resultMetadata,
    const RequestSettings& requestSettings,
    const std::vector<uint8_t>& compressedThumbnail = {}) {
  std::unique_ptr<ExifUtils> exifUtils(ExifUtils::create());
  exifUtils->initialize();

  // Make a copy of the metadata in order to convert it the HAL metadata
  // format (as opposed to the AIDL class) and use the setFromMetadata method
  // from ExifUtil
  camera_metadata_t* rawSettings =
      clone_camera_metadata((camera_metadata_t*)resultMetadata.metadata.data());
  if (rawSettings != nullptr) {
    android::hardware::camera::common::helper::CameraMetadata halMetadata(
        rawSettings);
    exifUtils->setFromMetadata(halMetadata, imageSize.width, imageSize.height);
  }
  exifUtils->setMake(VirtualCameraDevice::kDefaultMakeAndModel);
  exifUtils->setModel(VirtualCameraDevice::kDefaultMakeAndModel);
  exifUtils->setFlash(0);

  // ExifUtils::setOrientation expects degrees (0, 90, 180, 270) as its parameter,
  // not standard EXIF orientation values. It handles the mapping internally.
  exifUtils->setOrientation(requestSettings.jpegOrientation);

  if (requestSettings.gpsCoordinates.has_value()) {
    const GpsCoordinates& gps = requestSettings.gpsCoordinates.value();
    exifUtils->setGpsLatitude(gps.latitude);
    exifUtils->setGpsLongitude(gps.longitude);
    exifUtils->setGpsAltitude(gps.altitude);
    exifUtils->setGpsProcessingMethod(gps.provider);
    if (gps.timestamp.has_value()) {
      // The ANDROID_JPEG_GPS_TIMESTAMP metadata key is already in seconds since
      // epoch. We use it directly as std::time_t instead of dividing by 1000.
      std::time_t gpsTime = static_cast<std::time_t>(gps.timestamp.value());
      struct tm gpsTm;
      if (gmtime_r(&gpsTime, &gpsTm) != nullptr) {
        exifUtils->setGpsTimestamp(gpsTm);
      }
    }
  }

  std::time_t now_c = std::time(nullptr);
  struct tm localTm;
  if (localtime_r(&now_c, &localTm) != nullptr) {
    exifUtils->setDateTime(localTm);
  }

  std::vector<uint8_t> app1Data;

  size_t thumbnailDataSize = compressedThumbnail.size();
  const void* thumbnailData =
      thumbnailDataSize > 0
          ? reinterpret_cast<const void*>(compressedThumbnail.data())
          : nullptr;

  if (!exifUtils->generateApp1(thumbnailData, thumbnailDataSize)) {
    ALOGE("%s: Failed to generate APP1 segment for EXIF metadata", __func__);
    return app1Data;
  }

  const uint8_t* data = exifUtils->getApp1Buffer();
  const size_t size = exifUtils->getApp1Length();

  app1Data.insert(app1Data.end(), data, data + size);
  return app1Data;
}

static ndk::ScopedAStatus convertRgbaToYuv(
    std::shared_ptr<AHardwareBuffer> rgbaBuffer,
    std::shared_ptr<AHardwareBuffer> yuvBuffer, int width, int height,
    sp<Fence> fence = nullptr) {
  PlanesLockGuard rgbaLock(rgbaBuffer, AHARDWAREBUFFER_USAGE_CPU_READ_OFTEN,
                           nullptr);
  YCbCrLockGuard yuvLock(yuvBuffer, AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN,
                         fence);

  if (rgbaLock.getStatus() != OK || yuvLock.getStatus() != OK) {
    ALOGE("%s: Failed to lock buffers for CPU conversion", __func__);
    return cameraStatus(Status::INTERNAL_ERROR);
  }

  const uint8_t* src_rgba =
      static_cast<const uint8_t*>((*rgbaLock).planes[0].data);
  int src_stride_rgba = (*rgbaLock).planes[0].rowStride;
  uint8_t* dst_y = static_cast<uint8_t*>((*yuvLock).y);
  int dst_stride_y = (*yuvLock).ystride;
  uint8_t* dst_cb = static_cast<uint8_t*>((*yuvLock).cb);
  uint8_t* dst_cr = static_cast<uint8_t*>((*yuvLock).cr);
  int dst_stride_uv = (*yuvLock).cstride;

  const android_ycbcr& ycbr = *yuvLock;
  if (ycbr.chroma_step == 1) {
    ALOGV("CPU Fallback: Using libyuv::ABGRToJ420");
    libyuv::ABGRToJ420(src_rgba, src_stride_rgba, dst_y, dst_stride_y, dst_cb,
                       ycbr.cstride, dst_cr, ycbr.cstride, width, height);
  } else {
    // Round up the half width/height to correctly handle odd dimensions
    // and prevent out-of-bounds writes by libyuv.
    const int half_width = (width + 1) / 2;
    const int half_height = (height + 1) / 2;
    std::vector<uint8_t> tmp_u(half_width * half_height);
    std::vector<uint8_t> tmp_v(half_width * half_height);
    libyuv::ABGRToJ420(src_rgba, src_stride_rgba, dst_y, dst_stride_y,
                       tmp_u.data(), half_width, tmp_v.data(), half_width,
                       width, height);

    if (dst_cb < dst_cr) {
      ALOGV("CPU Fallback: Using libyuv::ABGRToJ420 + MergeUVPlane (NV12)");
      libyuv::MergeUVPlane(tmp_u.data(), half_width, tmp_v.data(), half_width,
                           dst_cb, dst_stride_uv, half_width, half_height);
    } else {
      ALOGV("CPU Fallback: Using libyuv::ABGRToJ420 + MergeUVPlane (NV21)");
      libyuv::MergeUVPlane(tmp_v.data(), half_width, tmp_u.data(), half_width,
                           dst_cr, dst_stride_uv, half_width, half_height);
    }
  }
  return ndk::ScopedAStatus::ok();
}

}  // namespace

VirtualCameraImageTransformingHandler::VirtualCameraImageTransformingHandler(
    VirtualCameraSessionContext& sessionContext, Resolution inputSurfaceSize,
    std::function<void(void)> frameReadyCallback)
    : mSessionContext{sessionContext},
      mUseCpuFallback(flags::virtual_camera_yuv_target_extension_fallback() &&
                      !isYuvTargetExtensionSupported()) {
  mEglDisplayContext = std::make_unique<EglDisplayContext>();
  mEglTextureYuvProgram =
      std::make_unique<EglTextureProgram>(EglTextureProgram::TextureFormat::YUV);
  mEglTextureRgbProgram = std::make_unique<EglTextureProgram>(
      EglTextureProgram::TextureFormat::RGBA);
  mEglSurfaceTexture = std::make_unique<EglSurfaceTexture>(
      inputSurfaceSize.width, inputSurfaceSize.height);
  mEglSurfaceTexture->setFrameAvailableListener(
      [frameReadyCallback]() { frameReadyCallback(); });
}

VirtualCameraImageTransformingHandler::~VirtualCameraImageTransformingHandler() {
}

bool VirtualCameraImageTransformingHandler::waitForInputFrame(
    const std::chrono::nanoseconds timeout) {
  return mEglSurfaceTexture->waitForNextFrame(timeout);
}

void VirtualCameraImageTransformingHandler::interruptWait() {
  mEglSurfaceTexture->interruptWait();
}

void VirtualCameraImageTransformingHandler::updateTexture() {
  mEglSurfaceTexture->updateTexture();
}

std::chrono::nanoseconds VirtualCameraImageTransformingHandler::getTimestamp() {
  return mEglSurfaceTexture->getTimestamp();
}

bool VirtualCameraImageTransformingHandler::isFirstFrameDrawn() {
  return mEglSurfaceTexture->isFirstFrameDrawn();
}

sp<Surface> VirtualCameraImageTransformingHandler::getInputSurface() {
  return mEglSurfaceTexture->getSurface();
}

std::shared_ptr<EglFrameBuffer>
VirtualCameraImageTransformingHandler::getRgbaFramebuffer(const int streamId) {
  std::optional<Stream> stream = mSessionContext.getStreamConfig(streamId);
  if (!stream.has_value()) {
    return nullptr;
  }

  uint32_t width = stream->width;
  uint32_t height = stream->height;
  if (stream->format == PixelFormat::BLOB) {
    Resolution res = roundTo2DctSize(Resolution(width, height));
    width = res.width;
    height = res.height;
  }

  auto it = mCachedRgbaFramebuffers.find(streamId);
  if (it != mCachedRgbaFramebuffers.end()) {
    if (it->second->getWidth() == width && it->second->getHeight() == height) {
      return it->second;
    }
  }

  std::shared_ptr<EglFrameBuffer> framebuffer = allocateEglFrameBuffer(
      mEglDisplayContext->getEglDisplay(), width, height,
      AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM, kGpuFramebufferUsage);
  if (framebuffer == nullptr) {
    ALOGE("%s: Failed to allocate intermediate RGBA framebuffer", __func__);
    return nullptr;
  }

  mCachedRgbaFramebuffers[streamId] = framebuffer;
  return framebuffer;
}

ndk::ScopedAStatus VirtualCameraImageTransformingHandler::fillOutputBuffer(
    const RequestSettings& requestSettings,
    const CaptureRequestBuffer& requestBuffer, const Stream& halStreamConfig,
    ::aidl::android::hardware::camera::device::CaptureResult& captureResult) {
  return (halStreamConfig.format == PixelFormat::BLOB)
             ? renderIntoBlobStreamBuffer(requestSettings, requestBuffer,
                                          captureResult)
             : renderIntoImageStreamBuffer(requestBuffer);
}

std::vector<uint8_t> VirtualCameraImageTransformingHandler::createThumbnail(
    Resolution resolution, int quality) {
  if (resolution.width == 0 || resolution.height == 0) {
    ALOGV("%s: Skipping thumbnail creation, zero size requested", __func__);
    return {};
  }

  ALOGV("%s: Creating thumbnail with size %d x %d, quality %d", __func__,
        resolution.width, resolution.height, quality);
  Resolution bufferSize = roundTo2DctSize(resolution);

  uint32_t thumbnailFormat = mUseCpuFallback
                                 ? AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM
                                 : AHARDWAREBUFFER_FORMAT_Y8Cb8Cr8_420;

  if (!mCachedThumbnailFramebuffer ||
      mCachedThumbnailFramebuffer->getWidth() != bufferSize.width ||
      mCachedThumbnailFramebuffer->getHeight() != bufferSize.height) {
    mCachedThumbnailFramebuffer = allocateEglFrameBuffer(
        mEglDisplayContext->getEglDisplay(), bufferSize.width,
        bufferSize.height, thumbnailFormat, kGpuFramebufferUsage);
  }

  if (!mCachedThumbnailFramebuffer) {
    ALOGE(
        "Failed to allocate temporary framebuffer for JPEG thumbnail "
        "compression");
    return {};
  }

  // TODO(b/324383963) Add support for letterboxing if the thumbnail sizes
  // doesn't correspond to input texture aspect ratio.
  if (!renderIntoEglFramebuffer(*mCachedThumbnailFramebuffer, /*fence=*/nullptr,
                                Rect(resolution.width, resolution.height))
           .isOk()) {
    ALOGE(
        "Failed to render input texture into temporary framebuffer for JPEG "
        "thumbnail");
    return {};
  }

  std::shared_ptr<AHardwareBuffer> thumbnailBuffer =
      mCachedThumbnailFramebuffer->getHardwareBuffer();

  if (mUseCpuFallback) {
    if (mCachedThumbnailYuvBuffer == nullptr || [&]() {
          AHardwareBuffer_Desc desc;
          AHardwareBuffer_describe(mCachedThumbnailYuvBuffer.get(), &desc);
          return desc.width != static_cast<uint32_t>(bufferSize.width) ||
                 desc.height != static_cast<uint32_t>(bufferSize.height);
        }()) {
      mCachedThumbnailYuvBuffer = allocateHardwareBuffer(
          bufferSize.width, bufferSize.height,
          AHARDWAREBUFFER_FORMAT_Y8Cb8Cr8_420, kCpuOnlyBufferUsage);
    }

    if (mCachedThumbnailYuvBuffer == nullptr) {
      ALOGE(
          "Failed to allocate temporary YUV buffer for JPEG thumbnail "
          "compression fallback");
      return {};
    }

    auto status =
        convertRgbaToYuv(mCachedThumbnailFramebuffer->getHardwareBuffer(),
                         mCachedThumbnailYuvBuffer, resolution.width,
                         resolution.height, /*fence=*/nullptr);
    if (!status.isOk()) {
      return {};
    }

    thumbnailBuffer = mCachedThumbnailYuvBuffer;
  }

  std::vector<uint8_t> compressedThumbnail;
  compressedThumbnail.resize(kJpegThumbnailBufferSize);
  ALOGD("%s: Compressing thumbnail %d x %d", __func__, resolution.width,
        resolution.height);
  std::optional<size_t> compressedSize = compressJpeg(
      resolution.width, resolution.height, quality, thumbnailBuffer, {},
      compressedThumbnail.size(), compressedThumbnail.data());
  if (!compressedSize.has_value()) {
    ALOGW("%s: Failed to compress jpeg thumbnail", __func__);
    return {};
  }
  compressedThumbnail.resize(compressedSize.value());
  return compressedThumbnail;
}

ndk::ScopedAStatus
VirtualCameraImageTransformingHandler::renderIntoBlobStreamBuffer(
    const RequestSettings& requestSettings,
    const CaptureRequestBuffer& requestBuffer,
    ::aidl::android::hardware::camera::device::CaptureResult& captureResult) {
  const std::chrono::nanoseconds before =
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch());
  const int streamId = requestBuffer.getStreamId();
  const int bufferId = requestBuffer.getBufferId();

  std::shared_ptr<AHardwareBuffer> targetBuffer =
      mSessionContext.fetchHardwareBuffer(streamId, bufferId);
  if (targetBuffer == nullptr) {
    ALOGE("%s: Failed to fetch hardware buffer %d for streamId %d", __func__,
          bufferId, streamId);
    return cameraStatus(Status::INTERNAL_ERROR);
  }

  std::optional<Stream> stream = mSessionContext.getStreamConfig(streamId);
  if (!stream.has_value()) {
    ALOGE("%s, failed to fetch information about stream %d", __func__, streamId);
    return cameraStatus(Status::INTERNAL_ERROR);
  }

  ALOGV("%s: Rendering JPEG with size %d x %d, quality %d", __func__,
        stream->width, stream->height, requestSettings.jpegQuality);

  // Let's create YUV framebuffer and render the surface into this.
  // This will take care about rescaling as well as potential format conversion.
  // The buffer dimensions need to be rounded to nearest multiple of JPEG DCT
  // size, however we pass the viewport corresponding to size of the stream so
  // the image will be only rendered to the area corresponding to the stream
  // size.
  Resolution bufferSize =
      roundTo2DctSize(Resolution(stream->width, stream->height));
  std::shared_ptr<AHardwareBuffer> yuvBuffer;

  if (mUseCpuFallback) {
    // 1. Render to intermediate RGBA buffer
    std::shared_ptr<EglFrameBuffer> rgbaFramebuffer =
        getRgbaFramebuffer(streamId);
    if (!rgbaFramebuffer) {
      return cameraStatus(Status::INTERNAL_ERROR);
    }
    // Intermediate buffer doesn't need to wait for the target buffer's fence.
    auto status = renderIntoEglFramebuffer(*rgbaFramebuffer, /*fence=*/nullptr,
                                           Rect(stream->width, stream->height));
    if (!status.isOk()) {
      return status;
    }

    // 2. Reuse/allocate temporary YUV buffer for compression
    yuvBuffer = mSessionContext.fetchOrCreateYuvHardwareBuffer(
        streamId, bufferSize.width, bufferSize.height);
    if (!yuvBuffer) {
      return cameraStatus(Status::INTERNAL_ERROR);
    }

    // 3. Convert RGBA to YUV
    auto convertStatus =
        convertRgbaToYuv(rgbaFramebuffer->getHardwareBuffer(), yuvBuffer,
                         stream->width, stream->height);
    if (!convertStatus.isOk()) {
      return convertStatus;
    }
  } else {
    // Direct YUV rendering for BLOB/JPEG (needs intermediate YUV for compression)
    std::shared_ptr<EglFrameBuffer> framebuffer =
        mSessionContext.fetchOrCreateYuvFramebuffer(
            mEglDisplayContext->getEglDisplay(), streamId, bufferSize.width,
            bufferSize.height);
    if (!framebuffer) {
      return cameraStatus(Status::INTERNAL_ERROR);
    }
    // Direct rendering to intermediate buffer also doesn't need the target fence yet.
    auto status = renderIntoEglFramebuffer(*framebuffer, /*fence=*/nullptr,
                                           Rect(stream->width, stream->height));
    if (!status.isOk()) {
      return status;
    }
    yuvBuffer = framebuffer->getHardwareBuffer();
  }

  // 4. Compress to JPEG
  // Wait for the acquisition fence of the target buffer before writing to it.
  PlanesLockGuard planesLock(targetBuffer, AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN,
                             requestBuffer.getFence());
  if (planesLock.getStatus() != OK) {
    ALOGE("Failed to lock hwBuffer planes");
    return cameraStatus(Status::INTERNAL_ERROR);
  }

  std::vector<uint8_t> app1ExifData =
      createExif(Resolution(stream->width, stream->height),
                 captureResult.result, requestSettings,
                 createThumbnail(requestSettings.thumbnailResolution,
                                 requestSettings.thumbnailJpegQuality));

  unsigned long outBufferSize = stream->bufferSize - sizeof(CameraBlob);
  void* outBuffer = (*planesLock).planes[0].data;
  std::optional<size_t> compressedSize =
      compressJpeg(stream->width, stream->height, requestSettings.jpegQuality,
                   yuvBuffer, app1ExifData, outBufferSize, outBuffer);
  if (!compressedSize.has_value()) {
    ALOGE("%s: Failed to compress JPEG image", __func__);
    return cameraStatus(Status::INTERNAL_ERROR);
  }

  // Add the transport header at the end of the JPEG output buffer.
  //
  // jpegBlobId must start at byte[buffer_size - sizeof(CameraBlob)],
  // where the buffer_size is the size of gralloc buffer.
  //
  // See
  // hardware/interfaces/camera/device/aidl/android/hardware/camera/device/CameraBlobId.aidl
  // for the full explanation of the following code.
  CameraBlob cameraBlob{
      .blobId = CameraBlobId::JPEG,
      .blobSizeBytes = static_cast<int32_t>(compressedSize.value())};

  // Copy the cameraBlob to the end of the JPEG buffer.
  uint8_t* jpegStreamEndAddress =
      reinterpret_cast<uint8_t*>((*planesLock).planes[0].data) +
      (stream->bufferSize - sizeof(cameraBlob));
  memcpy(jpegStreamEndAddress, &cameraBlob, sizeof(cameraBlob));

  const std::chrono::nanoseconds after =
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch());

  ALOGV("Rendering to buffer %d, stream %d took %lld ns", bufferId, streamId,
        after.count() - before.count());

  return ndk::ScopedAStatus::ok();
}

// Render current image to the YCbCr buffer.
// If fence is specified, this function will block until the fence is cleared
// before writing to the buffer.
// Always called on render thread.
ndk::ScopedAStatus
VirtualCameraImageTransformingHandler::renderIntoImageStreamBuffer(
    const CaptureRequestBuffer& requestBuffer) {
  const int streamId = requestBuffer.getStreamId();
  const int bufferId = requestBuffer.getBufferId();

  const std::optional<Stream> stream = mSessionContext.getStreamConfig(streamId);
  if (!stream.has_value()) {
    ALOGE("%s: Failed to get stream config for stream %d", __func__, streamId);
    return cameraStatus(Status::INTERNAL_ERROR);
  }

  // The CPU fallback pathway is only valid and safe for actual YUV-format
  // streams. Restricting this fallback strictly to YUV formats prevents severe
  // memory corruption or crashes if a new non-YUV format (such as depth or raw)
  // is ever added or requested, as the fallback expects a YUV destination
  // buffer. This already safely bypasses RGBA_8888 and IMPLEMENTATION_DEFINED
  // (which bypass CPU conversions).
  if (mUseCpuFallback && isYuvFormat(stream->format)) {
    ALOGV("%s: CPU Fallback Path", __func__);
    std::shared_ptr<EglFrameBuffer> framebuffer = getRgbaFramebuffer(streamId);
    if (!framebuffer) {
      ALOGE("%s: Failed to get RGBA framebuffer corresponding for streamId %d",
            __func__, streamId);
      return cameraStatus(Status::INTERNAL_ERROR);
    }

    // Wait for intermediate buffer readiness (if any), but not for the target
    // buffer's fence yet.
    ndk::ScopedAStatus status =
        renderIntoEglFramebuffer(*framebuffer, /*fence=*/nullptr);
    if (!status.isOk()) {
      return status;
    }

    std::shared_ptr<AHardwareBuffer> targetBuffer =
        mSessionContext.fetchHardwareBuffer(streamId, bufferId);
    if (!targetBuffer) {
      ALOGE(
          "%s: Failed to get a hardware buffer corresponding to buffer id "
          "%d for streamId %d",
          __func__, bufferId, streamId);
      return cameraStatus(Status::INTERNAL_ERROR);
    }

    // Pass the acquisition fence of the target buffer to convertRgbaToYuv.
    ndk::ScopedAStatus convertStatus = convertRgbaToYuv(
        framebuffer->getHardwareBuffer(), targetBuffer, framebuffer->getWidth(),
        framebuffer->getHeight(), requestBuffer.getFence());
    if (!convertStatus.isOk()) {
      return convertStatus;
    }
    return ndk::ScopedAStatus::ok();
  } else {
    ALOGV("GPU Fast Path: Direct rendering (YUV or RGB)");
    // Direct rendering - reuse EGL framebuffer from session context
    std::shared_ptr<EglFrameBuffer> framebuffer =
        mSessionContext.fetchOrCreateEglFramebuffer(
            mEglDisplayContext->getEglDisplay(), streamId, bufferId);
    if (!framebuffer) {
      ALOGE(
          "%s: Failed to get EGL framebuffer corresponding to buffer id "
          "%d for streamId %d",
          __func__, bufferId, streamId);
      return cameraStatus(Status::INTERNAL_ERROR);
    }
    return renderIntoEglFramebuffer(*framebuffer, requestBuffer.getFence());
  }
}

ndk::ScopedAStatus VirtualCameraImageTransformingHandler::renderIntoEglFramebuffer(
    EglFrameBuffer& framebuffer, sp<Fence> fence, std::optional<Rect> viewport) {
  ALOGV("%s", __func__);
  // Wait for fence to clear.
  if (fence != nullptr && fence->isValid()) {
    status_t ret = fence->wait(kAcquireFenceTimeout.count());
    if (ret != 0) {
      ALOGE("Timeout while waiting for the acquire fence for buffer");
      return cameraStatus(Status::INTERNAL_ERROR);
    }
  }

  mEglDisplayContext->makeCurrent();
  framebuffer.beforeDraw();

  Rect viewportRect =
      viewport.value_or(Rect(framebuffer.getWidth(), framebuffer.getHeight()));
  glViewport(viewportRect.left, viewportRect.top, viewportRect.getWidth(),
             viewportRect.getHeight());

  sp<GraphicBuffer> textureBuffer = mEglSurfaceTexture->getCurrentBuffer();
  if (textureBuffer == nullptr) {
    // If there's no current buffer, nothing was written to the surface and
    // texture is not initialized yet. Let's render the framebuffer black
    // instead of rendering the texture.
    glClearColor(0.0f, 0.5f, 0.5f, 0.0f);
    glClear(GL_COLOR_BUFFER_BIT);
  } else {
    const bool renderSuccess =
        isYuvFormat(static_cast<PixelFormat>(textureBuffer->getPixelFormat()))
            ? mEglTextureYuvProgram->draw(
                  mEglSurfaceTexture->getTextureId(),
                  mEglSurfaceTexture->getTransformMatrix())
            : mEglTextureRgbProgram->draw(
                  mEglSurfaceTexture->getTextureId(),
                  mEglSurfaceTexture->getTransformMatrix());
    if (!renderSuccess) {
      ALOGE("%s: Failed to render texture", __func__);
      return cameraStatus(Status::INTERNAL_ERROR);
    }
  }
  framebuffer.afterDraw();

  return ndk::ScopedAStatus::ok();
}

}  // namespace virtualcamera
}  // namespace companion
}  // namespace android
