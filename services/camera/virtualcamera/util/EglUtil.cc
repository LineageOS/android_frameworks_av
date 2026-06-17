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

// #define LOG_NDEBUG 0
#define LOG_TAG "EglUtil"
#include "EglUtil.h"

#include <vndk/hardware_buffer.h>

#include <cstring>

#include "EglDisplayContext.h"
#include "GLES/gl.h"
#include "Util.h"
#include "log/log.h"

namespace android {
namespace companion {
namespace virtualcamera {

// Lower bound for maximum supported texture size is at least 2048x2048
constexpr int kDefaultMaxTextureSize = 2048;

namespace {

class ScopedEglContextRestorer {
 public:
  ScopedEglContextRestorer()
      : mDisplay(eglGetCurrentDisplay()),
        mDraw(eglGetCurrentSurface(EGL_DRAW)),
        mRead(eglGetCurrentSurface(EGL_READ)),
        mContext(eglGetCurrentContext()) {
  }

  ScopedEglContextRestorer(const ScopedEglContextRestorer&) = delete;
  ScopedEglContextRestorer& operator=(const ScopedEglContextRestorer&) = delete;
  ScopedEglContextRestorer(ScopedEglContextRestorer&&) = delete;
  ScopedEglContextRestorer& operator=(ScopedEglContextRestorer&&) = delete;

  ~ScopedEglContextRestorer() {
    if (mContext != EGL_NO_CONTEXT) {
      if (!eglMakeCurrent(mDisplay, mDraw, mRead, mContext)) {
        ALOGW("Failed to restore EGL context: %#x", eglGetError());
      }
    }
  }

 private:
  EGLDisplay mDisplay;
  EGLSurface mDraw;
  EGLSurface mRead;
  EGLContext mContext;
};

}  // namespace

bool checkEglError(const char* operation) {
  GLenum err = glGetError();
  if (err == GL_NO_ERROR) {
    return false;
  }
  ALOGE("%s failed: %d", operation, err);
  return true;
}

bool isGlExtensionSupported(const char* extension) {
  const char* extensions =
      reinterpret_cast<const char*>(glGetString(GL_EXTENSIONS));
  if (extension == nullptr || extensions == nullptr) {
    return false;
  }
  return strstr(extensions, extension) != nullptr;
}

bool isYuvTargetExtensionSupported() {
  static const bool kIsYuvTargetSupported = [] {
    ScopedEglContextRestorer restorer;
    EglDisplayContext displayContext;
    return isGlExtensionSupported("GL_EXT_YUV_target") &&
           isGlExtensionSupported("GL_OES_EGL_image_external") &&
           isGlExtensionSupported("GL_OES_EGL_image_external_essl3");
  }();
  return kIsYuvTargetSupported;
}

int getMaximumTextureSize() {
  static const int kMaxTextureSize = [] {
    ScopedEglContextRestorer restorer;
    EglDisplayContext displayContext;
    int maxTextureSize = -1;
    glGetIntegerv(GL_MAX_TEXTURE_SIZE, &maxTextureSize);
    return maxTextureSize;
  }();
  if (kMaxTextureSize <= 0) {
    return kDefaultMaxTextureSize;
  }
  return kMaxTextureSize;
}

bool isImplementationDefinedNv21() {
  static const bool isNv21Format = [] {
    if (!isYuvTargetExtensionSupported()) {
      return false;
    }

    ALOGV("Determining layout for IMPLEMENTATION_DEFINED...");
    std::shared_ptr<AHardwareBuffer> buffer =
        allocateHardwareBuffer(64, 64, AHARDWAREBUFFER_FORMAT_IMPLEMENTATION_DEFINED,
                               AHARDWAREBUFFER_USAGE_CAMERA_WRITE |
                                   AHARDWAREBUFFER_USAGE_GPU_FRAMEBUFFER |
                                   AHARDWAREBUFFER_USAGE_CPU_READ_OFTEN |
                                   AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN);

    if (buffer == nullptr) {
      ALOGE("Failed to allocate AHardwareBuffer for layout check");
      return false;
    }

    YCbCrLockGuard ycbcrGuard(buffer, AHARDWAREBUFFER_USAGE_CPU_READ_OFTEN);
    bool isNv21 = false;
    if (ycbcrGuard.getStatus() == OK) {
      const android_ycbcr& ycbcr = *ycbcrGuard;
      uint8_t* cb = static_cast<uint8_t*>(ycbcr.cb);
      uint8_t* cr = static_cast<uint8_t*>(ycbcr.cr);
      isNv21 = (cr < cb);
      ALOGV(
          "Implementation defined buffer layout check: Cb pointer=%p, Cr "
          "pointer=%p",
          cb, cr);
    } else {
      ALOGE("Failed to lock YCbCr on allocated buffer for layout check");
    }

    ALOGI("Determined IMPLEMENTATION_DEFINED layout: %s",
          isNv21 ? "NV21" : "NV12");
    return isNv21;
  }();

  return isNv21Format;
}

}  // namespace virtualcamera
}  // namespace companion
}  // namespace android
