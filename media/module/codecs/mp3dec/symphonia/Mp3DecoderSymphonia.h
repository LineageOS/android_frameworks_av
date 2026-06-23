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

#ifndef MP3_DECODER_SYMPHONIA_H_
#define MP3_DECODER_SYMPHONIA_H_

#include <memory>
#include <stdint.h>
#include <stddef.h>

struct SymphoniaMp3Handle;

struct SymphoniaMp3Deleter {
    void operator()(SymphoniaMp3Handle* handle) const;
};

// Structure to hold information parsed from an MP3 frame header.
struct Mp3HeaderInfo {
    size_t frame_size;      // Size of the current MP3 frame in bytes.
    uint32_t sample_rate;   // Sample rate in Hz.
    uint32_t channels;      // Number of audio channels (e.g., 1 for mono, 2 for stereo).
    uint32_t bitrate;       // Bitrate of the MP3 stream in kbps.
    uint32_t num_samples;   // Number of audio samples contained in this frame.
};

class Mp3DecoderSymphonia {
public:
    static std::unique_ptr<Mp3DecoderSymphonia> Create();
    static int32_t parseHeader(uint32_t headerBits, Mp3HeaderInfo* outHeader);

    Mp3DecoderSymphonia();
    virtual ~Mp3DecoderSymphonia();

    int32_t init();
    int32_t decode(const uint8_t* inputPtr, size_t inputLen, uint8_t* outPtr,
            size_t* outLenBytes);
    void getParams(uint32_t* sampleRate, uint32_t* channels);
    void reset();

private:
    std::unique_ptr<SymphoniaMp3Handle, SymphoniaMp3Deleter> mHandle;
};

#endif  // MP3_DECODER_SYMPHONIA_H_
