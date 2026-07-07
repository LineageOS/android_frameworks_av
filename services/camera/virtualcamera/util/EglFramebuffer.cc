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
#define LOG_TAG "EglFramebuffer"
#include "EglFramebuffer.h"

#include <android_companion_virtualdevice_flags.h>

#include "EGL/eglext.h"
#include "EglUtil.h"
#include "GLES/gl.h"
#include "GLES2/gl2.h"
#include "GLES2/gl2ext.h"
#include "Util.h"
#include "android/hardware_buffer.h"
#include "log/log.h"

namespace android {
namespace companion {
namespace virtualcamera {

namespace {

namespace flags = ::android::companion::virtualdevice::flags;

GLenum getTextureTarget(const uint32_t format) {
  if (!flags::virtual_camera_yuv_target_extension_fallback()) {
    return GL_TEXTURE_EXTERNAL_OES;
  }

  const bool useExternalTexture =
      (format == AHARDWAREBUFFER_FORMAT_Y8Cb8Cr8_420) &&
      isYuvTargetExtensionSupported();
  return useExternalTexture ? GL_TEXTURE_EXTERNAL_OES : GL_TEXTURE_2D;
}

}  // namespace

EglFrameBuffer::EglFrameBuffer(EGLDisplay display,
                               std::shared_ptr<AHardwareBuffer> hwBuffer)
    : mHardwareBuffer(hwBuffer),
      mEglDisplay(display),
      mEglContext(eglGetCurrentContext()) {
  if (hwBuffer == nullptr) {
    ALOGE("Cannot construct EglFramebuffer from null hwBuffer");
    return;
  }

  AHardwareBuffer_Desc hwBufferDesc;
  AHardwareBuffer_describe(hwBuffer.get(), &hwBufferDesc);
  mWidth = hwBufferDesc.width;
  mHeight = hwBufferDesc.height;
  mTextureTarget = getTextureTarget(hwBufferDesc.format);

  EGLClientBuffer clientBuffer = eglGetNativeClientBufferANDROID(hwBuffer.get());
  mEglImageKhr = eglCreateImageKHR(display, EGL_NO_CONTEXT,
                                   EGL_NATIVE_BUFFER_ANDROID, clientBuffer, 0);
  if (mEglImageKhr == EGL_NO_IMAGE_KHR) {
    ALOGE("failed to create EGLImage: 0x%x", eglGetError());
    return;
  }

  // Create texture backed by the hardware buffer.
  glGenTextures(1, &mTextureId);
  glBindTexture(mTextureTarget, mTextureId);
  glEGLImageTargetTexture2DOES(mTextureTarget, (GLeglImageOES)mEglImageKhr);
  if (checkEglError("configure texture")) {
    return;
  }

  // Create framebuffer backed by the texture.
  glGenFramebuffers(1, &mFramebufferId);
  glBindFramebuffer(GL_FRAMEBUFFER, mFramebufferId);
  glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, mTextureTarget,
                         mTextureId, 0);
  GLenum status = glCheckFramebufferStatus(GL_FRAMEBUFFER);
  if (status != GL_FRAMEBUFFER_COMPLETE) {
    ALOGE("Failed to configure framebuffer for textureTarget %x, format %x",
          mTextureTarget, hwBufferDesc.format);
    return;  // false;
  }
  if (checkEglError("glCheckFramebufferStatus")) {
    return;  // false;
  }
}

EglFrameBuffer::~EglFrameBuffer() {
  EGLContext prevContext = eglGetCurrentContext();
  EGLSurface prevDrawSurface = eglGetCurrentSurface(EGL_DRAW);
  EGLSurface prevReadSurface = eglGetCurrentSurface(EGL_READ);
  bool contextSwitched = false;

  if (prevContext != mEglContext && mEglContext != EGL_NO_CONTEXT) {
    if (!eglMakeCurrent(mEglDisplay, EGL_NO_SURFACE, EGL_NO_SURFACE,
                        mEglContext)) {
      ALOGE(
          "Failed to make EGL context current to destroy EglFramebuffer "
          "resources. Error: %#x",
          eglGetError());
      // If we fail to make the context current (e.g. because it is actively
      // current on another thread), we must return early. Proceeding to destroy
      // resources without a valid context causes a hard driver crash.
      // This failure path intentionally leaks the EGL image, texture, and
      // framebuffer objects to prevent the fault.
      return;
    }
    contextSwitched = true;
  }

  if (mFramebufferId != 0) {
    glDeleteFramebuffers(1, &mFramebufferId);
  }
  if (mTextureId != 0) {
    glDeleteTextures(1, &mTextureId);
  }
  if (mEglImageKhr != EGL_NO_IMAGE_KHR) {
    eglDestroyImageKHR(mEglDisplay, mEglImageKhr);
  }

  if (contextSwitched) {
    eglMakeCurrent(mEglDisplay, prevDrawSurface, prevReadSurface, prevContext);
  }
}

bool EglFrameBuffer::beforeDraw() {
  glBindFramebuffer(GL_FRAMEBUFFER, mFramebufferId);
  if (checkEglError("glBindFramebuffer")) {
    return false;
  }

  glViewport(0, 0, mWidth, mHeight);

  return true;
}

bool EglFrameBuffer::afterDraw() {
  glFinish();
  glBindFramebuffer(GL_FRAMEBUFFER, 0);
  glBindTexture(mTextureTarget, 0);
  return true;
}

int EglFrameBuffer::getWidth() const {
  return mWidth;
}

int EglFrameBuffer::getHeight() const {
  return mHeight;
}

std::shared_ptr<AHardwareBuffer> EglFrameBuffer::getHardwareBuffer() {
  return mHardwareBuffer;
}

std::shared_ptr<EglFrameBuffer> allocateEglFrameBuffer(EGLDisplay eglDisplay,
                                                       int width, int height,
                                                       uint32_t format,
                                                       uint64_t usage) {
  std::shared_ptr<AHardwareBuffer> hwBuffer =
      allocateHardwareBuffer(width, height, format, usage);

  if (hwBuffer == nullptr) {
    ALOGE("%s: Failed to allocate hardware buffer for framebuffer", __func__);
    return nullptr;
  }
  return std::make_shared<EglFrameBuffer>(eglDisplay, hwBuffer);
}

}  // namespace virtualcamera
}  // namespace companion
}  // namespace android
