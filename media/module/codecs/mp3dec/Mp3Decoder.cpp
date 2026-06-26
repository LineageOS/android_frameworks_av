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

#define LOG_TAG "Mp3Decoder"
#include <log/log.h>
#include <stdlib.h>
#include <string.h>

#include "Mp3Decoder.h"
#include "pvmp3decoder_api.h"

std::unique_ptr<Mp3Decoder> Mp3Decoder::Create() {
    auto decoder = std::make_unique<Mp3Decoder>();
    if (decoder->init() == 0) {
        return decoder;
    }
    return nullptr;
}

Mp3Decoder::Mp3Decoder() : mConfig(nullptr), mDecoderBuf(nullptr) {}

Mp3Decoder::~Mp3Decoder() = default;

int32_t Mp3Decoder::init() {
    mConfig = std::make_unique<tPVMP3DecoderExternal>();
    if (!mConfig) return -1;
    mConfig->equalizerType = flat;
    mConfig->crcEnabled = false;

    size_t memRequirements = pvmp3_decoderMemRequirements();
    mDecoderBuf.reset(malloc(memRequirements));
    if (!mDecoderBuf) return -1;

    pvmp3_InitDecoder(mConfig.get(), mDecoderBuf.get());
    return 0;
}

int32_t Mp3Decoder::decode(const uint8_t* inputPtr, size_t inputLen, uint8_t* outPtr,
        size_t* outLenBytes) {
    if (!mConfig || !mDecoderBuf) return -1;

    mConfig->pInputBuffer = const_cast<uint8_t*>(inputPtr);
    mConfig->inputBufferCurrentLength = inputLen;
    mConfig->inputBufferMaxLength = 0;
    mConfig->inputBufferUsedLength = 0;
    mConfig->outputFrameSize = *outLenBytes / sizeof(int16_t);
    mConfig->pOutputBuffer = reinterpret_cast<int16_t*>(outPtr);

    ERROR_CODE decoderErr = pvmp3_framedecoder(mConfig.get(), mDecoderBuf.get());
    if (decoderErr != NO_DECODING_ERROR) {
        ALOGE("pvmp3_framedecoder returned error %d", decoderErr);
        if (decoderErr != NO_ENOUGH_MAIN_DATA_ERROR && decoderErr != SIDE_INFO_ERROR) {
            return -1;
        }
        // This is recoverable, just ignore the current frame and
        // play silence instead.
        memset(mConfig->pOutputBuffer, 0, mConfig->outputFrameSize * sizeof(int16_t));
    }

    *outLenBytes = mConfig->outputFrameSize * sizeof(int16_t);
    return 0;
}

void Mp3Decoder::getParams(uint32_t* sampleRate, uint32_t* channels) {
    if (mConfig) {
        *sampleRate = mConfig->samplingRate;
        *channels = mConfig->num_channels;
    }
}

void Mp3Decoder::reset() {
    if (mConfig && mDecoderBuf) {
        pvmp3_InitDecoder(mConfig.get(), mDecoderBuf.get());
    }
}
