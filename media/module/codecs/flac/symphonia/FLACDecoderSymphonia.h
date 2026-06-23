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

#ifndef FLAC_DECODER_SYMPHONIA_H_
#define FLAC_DECODER_SYMPHONIA_H_

#include <memory>
#include <vector>
#include <media/stagefright/foundation/ABase.h>
#include <utils/Errors.h>

extern "C" {
    struct SymphoniaFlacHandle;
    struct SymphoniaStreamInfo {
        uint32_t sample_rate;
        uint32_t channels;
        uint32_t bits_per_sample;
        uint32_t max_blocksize;
        uint32_t max_framesize;
        uint64_t total_samples;
    };

    SymphoniaFlacHandle *symphonia_flac_decoder_create(const uint8_t *stream_info_ptr,
            size_t stream_info_len, SymphoniaStreamInfo *out_info);
    int32_t symphonia_flac_decoder_decode(SymphoniaFlacHandle *handle, const uint8_t *input_ptr,
            size_t input_len, uint8_t *out_ptr, size_t *out_len_bytes, bool output_float);
    void symphonia_flac_decoder_reset(SymphoniaFlacHandle *handle);
    void symphonia_flac_decoder_free(SymphoniaFlacHandle *handle);
}

namespace android {

struct SymphoniaFlacDeleter {
    void operator()(SymphoniaFlacHandle* handle) const;
};

class FLACDecoderSymphonia {
public:
    enum {
        kMaxChannels = 8,
    };

    static std::unique_ptr<FLACDecoderSymphonia> Create();
    FLACDecoderSymphonia();
    virtual ~FLACDecoderSymphonia();

    status_t init();

    SymphoniaStreamInfo getStreamInfo() const {
        return mRustInfo;
    }
    status_t parseMetadata(const uint8_t *inBuffer, size_t inBufferLen);
    status_t decodeOneFrame(const uint8_t *inBuffer, size_t inBufferLen,
            void *outBuffer, size_t *outBufferLen, bool outputFloat = false);
    void flush();

private:
    std::unique_ptr<SymphoniaFlacHandle, SymphoniaFlacDeleter> mHandle;
    SymphoniaStreamInfo mRustInfo;
    bool mStreamInfoValid;

    DISALLOW_EVIL_CONSTRUCTORS(FLACDecoderSymphonia);
};

}  // namespace android

#endif  // FLAC_DECODER_SYMPHONIA_H_
