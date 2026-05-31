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

//#define LOG_NDEBUG 0
#define LOG_TAG "codec2"
#include <log/log.h>

#include "HeadlessSurface.h"
#include <android-base/logging.h>
#include <gui/BufferItem.h>

namespace android {

std::shared_ptr<HeadlessSurface> HeadlessSurface::Create() {
    std::shared_ptr<HeadlessSurface> surface(new HeadlessSurface());
    surface->init();
    return surface;
}

HeadlessSurface::HeadlessSurface()
    : mSurfaceListener(new StubSurfaceListener),
      mGeneration(1) {
}

void HeadlessSurface::init() {
    std::tie(mBufferConsumer, mSurface) =
            BufferItemConsumer::create(GRALLOC_USAGE_SW_READ_OFTEN);
    CHECK(mSurface != nullptr);

    // Register the consumer-side FrameAvailableListener to process and release frames
    mFrameListener = new FrameListener(weak_from_this());
    mBufferConsumer->setFrameAvailableListener(mFrameListener);

    // Connect the producer side to NATIVE_WINDOW_API_MEDIA using the dummy stub listener
    status_t err = mSurface->connect(NATIVE_WINDOW_API_MEDIA, mSurfaceListener);
    if (err != OK) {
        ALOGE("Failed to connect surface as MEDIA: %d", err);
    }

    err = mSurface->setGenerationNumber(mGeneration);
    if (err != OK) {
        ALOGE("Failed to set generation number on surface: %d", err);
    }
}

HeadlessSurface::~HeadlessSurface() {
    if (mBufferConsumer != nullptr) {
        mBufferConsumer->setFrameAvailableListener(nullptr);
    }
}

void HeadlessSurface::configure(int maxDequeueBuffers, int64_t dequeueTimeoutNs) {
    mSurface->setDequeueTimeout(dequeueTimeoutNs);
    mSurface->setMaxDequeuedBufferCount(maxDequeueBuffers);
}

void HeadlessSurface::setCallback(std::function<void(uint32_t)> onBufferReleased) {
    mOnBufferReleased = onBufferReleased;
}

sp<Surface> HeadlessSurface::getSurface() const {
    return mSurface;
}

uint32_t HeadlessSurface::getGeneration() const {
    return mGeneration;
}

HeadlessSurface::FrameListener::FrameListener(std::weak_ptr<HeadlessSurface> parent)
    : mParent(parent) {}

void HeadlessSurface::FrameListener::onFrameAvailable(const BufferItem& /* item */) {
    auto parent = mParent.lock();
    if (!parent) {
        ALOGD("FrameListener: parent HeadlessSurface is dead, exiting callback");
        return;
    }
    BufferItem item;
    int count = 0;
    while (parent->mBufferConsumer->acquireBuffer(&item, 0) == OK) {
        parent->mBufferConsumer->releaseBuffer(item);
        count++;
        if (parent->mOnBufferReleased) {
            parent->mOnBufferReleased(parent->mGeneration);
        }
    }
    ALOGV("HeadlessSurface::FrameListener: acquired and released %d buffers", count);
}

} // namespace android
