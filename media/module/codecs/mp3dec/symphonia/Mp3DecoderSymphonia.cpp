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

#define LOG_TAG "Mp3DecoderSymphonia"
#include <log/log.h>
#include <string.h>

#include "Mp3DecoderSymphonia.h"
#include "SymphoniaMp3Shim.h"

void SymphoniaMp3Deleter::operator()(SymphoniaMp3Handle* handle) const {
    symphonia_mp3_decoder_free(handle);
}

std::unique_ptr<Mp3DecoderSymphonia> Mp3DecoderSymphonia::Create() {
    auto decoder = std::make_unique<Mp3DecoderSymphonia>();
    if (decoder->init() == 0) {
        return decoder;
    }
    return nullptr;
}

int32_t Mp3DecoderSymphonia::parseHeader(uint32_t headerBits, Mp3HeaderInfo* outHeader) {
    SymphoniaMp3Header rustHeader;
    int32_t res = symphonia_mp3_parse_header(headerBits, &rustHeader);
    if (res == 0) {
        outHeader->frame_size = rustHeader.frame_size;
        outHeader->sample_rate = rustHeader.sample_rate;
        outHeader->channels = rustHeader.channels;
        outHeader->bitrate = rustHeader.bitrate;
        outHeader->num_samples = rustHeader.num_samples;
    }
    return res;
}

Mp3DecoderSymphonia::Mp3DecoderSymphonia() : mHandle(nullptr) {}

Mp3DecoderSymphonia::~Mp3DecoderSymphonia() = default;

int32_t Mp3DecoderSymphonia::init() {
    mHandle.reset(symphonia_mp3_decoder_create());
    if (!mHandle) {
        ALOGE("Failed to create Symphonia MP3 decoder backend instance");
        return -1;
    }
    return 0;
}

int32_t Mp3DecoderSymphonia::decode(const uint8_t* inputPtr, size_t inputLen, uint8_t* outPtr,
        size_t* outLenBytes) {
    if (!mHandle) return -1;
    return symphonia_mp3_decoder_decode(mHandle.get(), inputPtr, inputLen, outPtr, outLenBytes);
}

void Mp3DecoderSymphonia::getParams(uint32_t* sampleRate, uint32_t* channels) {
    if (!mHandle) return;
    SymphoniaMp3Params params;
    symphonia_mp3_decoder_get_params(mHandle.get(), &params);
    *sampleRate = params.sample_rate;
    *channels = params.channels;
}

void Mp3DecoderSymphonia::reset() {
    if (mHandle) {
        symphonia_mp3_decoder_reset(mHandle.get());
    }
}
