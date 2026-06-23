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

#ifndef MP3_DECODER_H_
#define MP3_DECODER_H_

#include <memory>
#include <stdint.h>
#include <stdlib.h>

struct tPVMP3DecoderExternal;

struct MallocDeleter {
    void operator()(void* ptr) const {
        ::free(ptr);
    }
};

class Mp3Decoder {
public:
    static std::unique_ptr<Mp3Decoder> Create();
    Mp3Decoder();
    virtual ~Mp3Decoder();

    int32_t init();
    int32_t decode(const uint8_t* inputPtr, size_t inputLen, uint8_t* outPtr,
            size_t* outLenBytes);
    void getParams(uint32_t* sampleRate, uint32_t* channels);
    void reset();

private:
    std::unique_ptr<tPVMP3DecoderExternal> mConfig;
    std::unique_ptr<void, MallocDeleter> mDecoderBuf;
};

#endif  // MP3_DECODER_H_
