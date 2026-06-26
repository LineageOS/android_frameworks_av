// Copyright (C) 2026 The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Rust shim for the Symphonia MP3 decoder.

use stagefright_mediaerrors_bindgen::{ERROR_BUFFER_TOO_SMALL, ERROR_MALFORMED, OK};

use symphonia::core::audio::{AudioBufferRef, Signal};
use symphonia::core::codecs::{CODEC_TYPE_MP3, CodecParameters, Decoder, DecoderOptions};
use symphonia::core::formats::Packet;
use symphonia_bundle_mp3::Mp3Decoder;

/// Opaque handle for the C++ side
pub struct SymphoniaMp3Handle {
    /// The Symphonia MP3 decoder instance
    decoder: Mp3Decoder,
    /// Last detected sample rate
    last_sample_rate: u32,
    /// Last detected channel count
    last_channels: u32,
}

/// MP3 Parameters returned to C++
#[repr(C)]
pub struct SymphoniaMp3Params {
    /// Sample rate in Hz
    pub sample_rate: u32,
    /// Number of channels
    pub channels: u32,
}

/// Result of parsing an MP3 header
#[repr(C)]
pub struct SymphoniaMp3Header {
    /// Frame size in bytes
    pub frame_size: usize,
    /// Sample rate in Hz
    pub sample_rate: u32,
    /// Number of channels
    pub channels: u32,
    /// Bitrate in kbps
    pub bitrate: u32,
    /// Number of samples in the frame
    pub num_samples: u32,
}

/// Creates a new Symphonia MP3 decoder.
///
/// # Safety
///
/// This function is safe to call as it does not take any pointers.
/// The returned pointer must be freed with `symphonia_mp3_decoder_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn symphonia_mp3_decoder_create() -> *mut SymphoniaMp3Handle {
    let mut params = CodecParameters::new();
    params.for_codec(CODEC_TYPE_MP3);
    let options = DecoderOptions::default();

    match Mp3Decoder::try_new(&params, &options) {
        Ok(decoder) => Box::into_raw(Box::new(SymphoniaMp3Handle {
            decoder,
            last_sample_rate: 0,
            last_channels: 0,
        })),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Parses an MP3 header from the provided 4-byte buffer.
/// Returns 0 on success, or a negative error code on failure.
///
/// # Safety
///
/// * `out_header` must be a valid pointer to `SymphoniaMp3Header`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn symphonia_mp3_parse_header(
    header: u32,
    out_header: *mut SymphoniaMp3Header,
) -> i32 {
    if out_header.is_null() {
        return ERROR_MALFORMED;
    }

    if (header & 0xffe0_0000) != 0xffe0_0000 {
        return ERROR_MALFORMED;
    }

    let version = (header >> 19) & 3;
    if version == 1 {
        return ERROR_MALFORMED;
    }

    let layer = (header >> 17) & 3;
    if layer == 0 {
        return ERROR_MALFORMED;
    }

    let bitrate_index = (header >> 12) & 0x0f;
    if bitrate_index == 0 || bitrate_index == 0x0f {
        return ERROR_MALFORMED;
    }

    let sampling_rate_index = (header >> 10) & 3;
    if sampling_rate_index == 3 {
        return ERROR_MALFORMED;
    }

    let mut sampling_rate = match sampling_rate_index {
        0 => 44100,
        1 => 48000,
        2 => 32000,
        _ => return ERROR_MALFORMED,
    };

    if version == 2 {
        sampling_rate /= 2;
    } else if version == 0 {
        sampling_rate /= 4;
    }

    let padding = (header >> 9) & 1;

    let bitrate;
    let num_samples;
    let frame_size;

    if layer == 3 {
        // layer I
        let bitrate_table_v1 = [32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448];
        let bitrate_table_v2 = [32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256];

        bitrate = if version == 3 {
            bitrate_table_v1[bitrate_index as usize - 1]
        } else {
            bitrate_table_v2[bitrate_index as usize - 1]
        };

        num_samples = 384;
        frame_size = (12000 * bitrate / sampling_rate + padding) * 4;
    } else {
        // layer II or III
        let bitrate_table_v1_l2 = [32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384];
        let bitrate_table_v1_l3 = [32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320];
        let bitrate_table_v2 = [8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];

        if version == 3 {
            bitrate = if layer == 2 {
                bitrate_table_v1_l2[bitrate_index as usize - 1]
            } else {
                bitrate_table_v1_l3[bitrate_index as usize - 1]
            };
            num_samples = 1152;
            frame_size = 144000 * bitrate / sampling_rate + padding;
        } else {
            // V2 or V2.5
            bitrate = bitrate_table_v2[bitrate_index as usize - 1];
            num_samples = if layer == 1 { 576 } else { 1152 };
            let tmp = if layer == 1 { 72000 } else { 144000 };
            frame_size = tmp * bitrate / sampling_rate + padding;
        }
    }

    let channel_mode = (header >> 6) & 3;
    let channels = if channel_mode == 3 { 1 } else { 2 };

    // SAFETY: The caller must ensure out_header is a valid pointer. (We checked for null above).
    let out = unsafe { &mut *out_header };
    out.frame_size = frame_size as usize;
    out.sample_rate = sampling_rate;
    out.channels = channels;
    out.bitrate = bitrate;
    out.num_samples = num_samples;

    OK
}

/// Decodes a single MP3 frame.
///
/// # Safety
///
/// * `handle` must be a valid pointer returned by `symphonia_mp3_decoder_create`.
/// * `input_ptr` must point to a valid buffer of `input_len` bytes.
/// * `out_ptr` must point to a valid, initialized buffer of at least `out_len_bytes` bytes.
/// * `out_len_bytes` must be a valid pointer to a `usize`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn symphonia_mp3_decoder_decode(
    handle: *mut SymphoniaMp3Handle,
    input_ptr: *const u8,
    input_len: usize,
    out_ptr: *mut u8,
    out_len_bytes: *mut usize,
) -> i32 {
    if handle.is_null() || input_ptr.is_null() || out_ptr.is_null() || out_len_bytes.is_null() {
        return ERROR_MALFORMED;
    }

    // SAFETY: The caller must ensure handle is a valid pointer. (We checked for null above).
    let handle = unsafe { &mut *handle };
    // SAFETY: The caller must ensure input_ptr is a valid pointer for input_len bytes. (We checked for null above).
    let input = unsafe { std::slice::from_raw_parts(input_ptr, input_len) };
    // SAFETY: The caller must ensure out_len_bytes is a valid pointer. (We checked for null above).
    let out_len = unsafe { *out_len_bytes };
    // SAFETY: The caller must ensure out_ptr is a valid pointer for out_len bytes. (We checked for null above).
    let out_buf = unsafe { std::slice::from_raw_parts_mut(out_ptr, out_len) };

    let packet = Packet::new_from_slice(0, 0, 0, input);

    match handle.decoder.decode(&packet) {
        Ok(decoded) => {
            let spec = *decoded.spec();
            let num_channels = spec.channels.count();
            let Some(total_samples) = decoded.frames().checked_mul(num_channels) else {
                return ERROR_MALFORMED;
            };
            let Some(required_bytes) = total_samples.checked_mul(2) else {
                return ERROR_MALFORMED;
            }; // i16 only

            if out_buf.len() < required_bytes {
                return ERROR_BUFFER_TOO_SMALL;
            }

            // SAFETY: The output buffer is allocated by C++ and its size is verified.
            // Reinterpreting [u8] as [i16] is always valid.
            let (prefix, shorts, suffix) =
                unsafe { out_buf[..required_bytes].align_to_mut::<i16>() };
            if !prefix.is_empty() || !suffix.is_empty() {
                return ERROR_MALFORMED;
            }

            if !interleave_i16(decoded, shorts) {
                return ERROR_MALFORMED;
            }

            handle.last_sample_rate = spec.rate;
            handle.last_channels = num_channels as u32;

            // SAFETY: The caller must ensure out_len_bytes is a valid pointer. (We checked for null above).
            unsafe {
                *out_len_bytes = required_bytes;
            }
            OK
        }
        Err(_) => {
            // For MP3, mirroring legacy behavior: on recoverable error (like bit reservoir issues),
            // return a full frame of silence.
            let Some(header_bytes) = input.first_chunk::<4>() else {
                return ERROR_MALFORMED;
            };
            let header_bits = u32::from_be_bytes(*header_bytes);
            if (header_bits & 0xffe0_0000) != 0xffe0_0000 {
                return ERROR_MALFORMED;
            }

            let mut header = std::mem::MaybeUninit::<SymphoniaMp3Header>::uninit();
            // SAFETY: header is a valid pointer to SymphoniaMp3Header.
            // symphonia_mp3_parse_header will initialize it on success.
            let result = unsafe { symphonia_mp3_parse_header(header_bits, header.as_mut_ptr()) };
            if result != OK {
                return ERROR_MALFORMED;
            }

            // SAFETY: symphonia_mp3_parse_header returns OK, so header is initialized.
            let header = unsafe { header.assume_init() };
            let required_bytes = (header.num_samples * header.channels * 2) as usize;
            if out_buf.len() < required_bytes {
                return ERROR_BUFFER_TOO_SMALL;
            }

            out_buf[..required_bytes].fill(0);
            // SAFETY: The caller must ensure out_len_bytes is a valid pointer. (We checked for null above).
            unsafe {
                *out_len_bytes = required_bytes;
            }
            handle.last_sample_rate = header.sample_rate;
            handle.last_channels = header.channels;
            OK
        }
    }
}

/// Gets the current audio parameters.
///
/// # Safety
///
/// * `handle` must be a valid pointer returned by `symphonia_mp3_decoder_create`.
/// * `out_params` must be a valid pointer to `SymphoniaMp3Params`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn symphonia_mp3_decoder_get_params(
    handle: *mut SymphoniaMp3Handle,
    out_params: *mut SymphoniaMp3Params,
) {
    if !handle.is_null() && !out_params.is_null() {
        // SAFETY: The caller must ensure handle is a valid pointer. (We checked for null above).
        let handle = unsafe { &*handle };
        // SAFETY: The caller must ensure out_params is a valid pointer. (We checked for null above).
        let out_params = unsafe { &mut *out_params };

        out_params.sample_rate = handle.last_sample_rate;
        out_params.channels = handle.last_channels;
    }
}

/// Resets the decoder state.
///
/// # Safety
///
/// * `handle` must be a valid pointer returned by `symphonia_mp3_decoder_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn symphonia_mp3_decoder_reset(handle: *mut SymphoniaMp3Handle) {
    if !handle.is_null() {
        // SAFETY: The caller must ensure handle is a valid pointer. (We checked for null above).
        let handle = unsafe { &mut *handle };
        handle.decoder.reset();
    }
}

/// Frees the decoder.
///
/// # Safety
///
/// * `handle` must be a valid pointer returned by `symphonia_mp3_decoder_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn symphonia_mp3_decoder_free(handle: *mut SymphoniaMp3Handle) {
    if !handle.is_null() {
        // SAFETY: handle was returned by Box::into_raw in symphonia_mp3_decoder_create.
        // It is non-null and was not previously freed.
        unsafe {
            drop(Box::from_raw(handle));
        }
    }
}

/// Manually interleave audio data from Symphonia's planar buffers into an interleaved output buffer.
/// This avoids an extra copy that would be introduced by using Symphonia's `SampleBuffer`.
fn interleave_i16(decoded: AudioBufferRef<'_>, out: &mut [i16]) -> bool {
    let n_channels = decoded.spec().channels.count();
    let n_frames = decoded.frames();

    match decoded {
        AudioBufferRef::S16(buf) => {
            for f in 0..n_frames {
                for c in 0..n_channels {
                    out[f * n_channels + c] = buf.chan(c)[f];
                }
            }
            true
        }
        AudioBufferRef::F32(buf) => {
            for f in 0..n_frames {
                for c in 0..n_channels {
                    let sample = buf.chan(c)[f];
                    // Manual scaling and clipping to i16
                    out[f * n_channels + c] = (sample * 32768.0).clamp(-32768.0, 32767.0) as i16;
                }
            }
            true
        }
        _ => false,
    }
}
