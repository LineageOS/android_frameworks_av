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

#define LOG_TAG "FLACDecoderSymphonia"
#include <utils/Log.h>

#include "FLACDecoderSymphonia.h"
#include <media/stagefright/MediaErrors.h>

namespace android {

void SymphoniaFlacDeleter::operator()(SymphoniaFlacHandle* handle) const {
    symphonia_flac_decoder_free(handle);
}

std::unique_ptr<FLACDecoderSymphonia> FLACDecoderSymphonia::Create() {
    auto decoder = std::make_unique<FLACDecoderSymphonia>();
    if (decoder->init() != OK) {
        return nullptr;
    }
    return decoder;
}

FLACDecoderSymphonia::FLACDecoderSymphonia()
    : mHandle(nullptr),
      mStreamInfoValid(false) {
    memset(&mRustInfo, 0, sizeof(mRustInfo));
}

FLACDecoderSymphonia::~FLACDecoderSymphonia() = default;

status_t FLACDecoderSymphonia::init() {
    return OK;
}

status_t FLACDecoderSymphonia::parseMetadata(const uint8_t *inBuffer, size_t inBufferLen) {
    if (mStreamInfoValid) {
        return ERROR_MALFORMED;
    }
    mHandle.reset(symphonia_flac_decoder_create(inBuffer, inBufferLen, &mRustInfo));
    if (mHandle == nullptr) {
        ALOGE("parseMetadata: failed to create Symphonia FLAC decoder");
        return ERROR_MALFORMED;
    }

    mStreamInfoValid = true;
    return OK;
}

status_t FLACDecoderSymphonia::decodeOneFrame(const uint8_t *inBuffer, size_t inBufferLen,
        void *outBuffer, size_t *outBufferLen, bool outputFloat) {
    if (mHandle == nullptr) {
        ALOGE("decodeOneFrame: decoder not initialized");
        return NO_INIT;
    }

    // Rust decoder returns 0 on success, or negative media error code
    int32_t res = symphonia_flac_decoder_decode(mHandle.get(), inBuffer, inBufferLen,
            (uint8_t*)outBuffer, outBufferLen, outputFloat);
    if (res != 0) {
        ALOGE("decodeOneFrame: Symphonia decoder returned error %d", res);
        return ERROR_MALFORMED;
    }

    return OK;
}

void FLACDecoderSymphonia::flush() {
    if (mHandle != nullptr) {
        symphonia_flac_decoder_reset(mHandle.get());
    }
    mStreamInfoValid = false;
}

}  // namespace android
