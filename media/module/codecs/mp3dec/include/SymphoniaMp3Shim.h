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

#ifndef SYMPHONIA_MP3_SHIM_H_
#define SYMPHONIA_MP3_SHIM_H_

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Opaque handle for the Symphonia MP3 decoder
struct SymphoniaMp3Handle;

// MP3 Parameters returned to C++
struct SymphoniaMp3Params {
    uint32_t sample_rate;
    uint32_t channels;
};

// Result of parsing an MP3 header
struct SymphoniaMp3Header {
    size_t frame_size;
    uint32_t sample_rate;
    uint32_t channels;
    uint32_t bitrate;
    uint32_t num_samples;
};

// Creates a new Symphonia MP3 decoder.
struct SymphoniaMp3Handle* symphonia_mp3_decoder_create();

// Parses an MP3 header from the provided 4-byte buffer.
// Returns 0 on success, or a negative error code on failure.
int32_t symphonia_mp3_parse_header(
        uint32_t header_bits,
        struct SymphoniaMp3Header* out_header);

// Decodes a single MP3 frame.
// out_len_bytes should initially contain the size of the output buffer.
// On success, it will be updated with the actual number of bytes written.
int32_t symphonia_mp3_decoder_decode(
        struct SymphoniaMp3Handle* handle,
        const uint8_t* input_ptr,
        size_t input_len,
        uint8_t* out_ptr,
        size_t* out_len_bytes);

// Gets the current audio parameters.
void symphonia_mp3_decoder_get_params(
        struct SymphoniaMp3Handle* handle,
        struct SymphoniaMp3Params* out_params);

// Resets the decoder state.
void symphonia_mp3_decoder_reset(struct SymphoniaMp3Handle* handle);

// Frees the decoder.
void symphonia_mp3_decoder_free(struct SymphoniaMp3Handle* handle);

#ifdef __cplusplus
}
#endif

#endif  // SYMPHONIA_MP3_SHIM_H_
