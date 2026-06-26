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

//! Rust shim for the Symphonia FLAC decoder.

use stagefright_mediaerrors_bindgen::{ERROR_BUFFER_TOO_SMALL, ERROR_MALFORMED, OK};

const FLAC_STREAMINFO_SIZE: usize = 34;

use symphonia::core::audio::{AudioBufferRef, Signal};
use symphonia::core::codecs::{CODEC_TYPE_FLAC, CodecParameters, Decoder, DecoderOptions};
use symphonia::core::formats::Packet;
use symphonia::core::io::{BufReader, ReadBytes};
use symphonia_bundle_flac::FlacDecoder;
use symphonia_utils_xiph::flac::metadata::{MetadataBlockHeader, MetadataBlockType, StreamInfo};

/// Opaque handle for the C++ side
pub struct SymphoniaFlacHandle {
    decoder: FlacDecoder,
}

/// Stream information returned to C++
#[repr(C)]
pub struct SymphoniaStreamInfo {
    /// Sample rate in Hz
    pub sample_rate: u32,
    /// Number of channels
    pub channels: u32,
    /// Bits per sample
    pub bits_per_sample: u32,
    /// Maximum block size in frames
    pub max_blocksize: u32,
    /// Maximum frame size in bytes
    pub max_framesize: u32,
    /// Total samples in the stream
    pub total_samples: u64,
}

fn create_decoder_internal(
    mut data: &[u8],
    out_info: &mut SymphoniaStreamInfo,
) -> Option<Box<SymphoniaFlacHandle>> {
    // 1. Skip "fLaC" marker if present
    if data.starts_with(b"fLaC") {
        data = &data[4..];
    }

    // 2. Search for the STREAMINFO block.
    let mut reader = BufReader::new(data);
    let mut stream_info_raw = None;

    if data.len() == FLAC_STREAMINFO_SIZE {
        stream_info_raw = Some(data.to_vec());
    } else {
        while let Ok(header) = MetadataBlockHeader::read(&mut reader) {
            if header.block_type == MetadataBlockType::StreamInfo {
                if header.block_len == FLAC_STREAMINFO_SIZE as u32 {
                    let mut buf = vec![0u8; FLAC_STREAMINFO_SIZE];
                    if reader.read_buf_exact(&mut buf).is_ok() {
                        stream_info_raw = Some(buf);
                    }
                }
                break;
            } else if reader.ignore_bytes(header.block_len as u64).is_err() {
                break;
            }
            if header.is_last {
                break;
            }
        }
    }

    let raw_bytes = stream_info_raw?;

    // Parse metadata for C++ side using the raw bytes
    let info = StreamInfo::read(&mut BufReader::new(&raw_bytes)).ok()?;

    out_info.sample_rate = info.sample_rate;
    out_info.channels = info.channels.count() as u32;
    out_info.bits_per_sample = info.bits_per_sample;
    out_info.max_blocksize = u32::from(info.block_len_max);
    out_info.max_framesize = info.frame_byte_len_max;
    out_info.total_samples = info.n_samples.unwrap_or(0);

    let mut params = CodecParameters::new();
    params.for_codec(CODEC_TYPE_FLAC);
    params.with_extra_data(raw_bytes.into_boxed_slice());

    let options = DecoderOptions::default();

    let decoder = FlacDecoder::try_new(&params, &options).ok()?;
    Some(Box::new(SymphoniaFlacHandle { decoder }))
}

/// Creates a new Symphonia FLAC decoder.
///
/// # Safety
///
/// * `stream_info_ptr` must point to a valid buffer of `stream_info_len` bytes.
/// * `out_info` must point to a valid `SymphoniaStreamInfo` struct.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn symphonia_flac_decoder_create(
    stream_info_ptr: *const u8,
    stream_info_len: usize,
    out_info: *mut SymphoniaStreamInfo,
) -> *mut SymphoniaFlacHandle {
    if stream_info_ptr.is_null() || stream_info_len == 0 || out_info.is_null() {
        return std::ptr::null_mut();
    }

    // SAFETY: stream_info_ptr is verified to be non-null. The caller must ensure it is a valid pointer for stream_info_len bytes.
    let data = unsafe { std::slice::from_raw_parts(stream_info_ptr, stream_info_len) };

    // SAFETY: out_info is verified to be non-null. The caller must ensure it is a valid pointer.
    let out_info_ref = unsafe { &mut *out_info };

    match create_decoder_internal(data, out_info_ref) {
        Some(handle) => Box::into_raw(handle),
        None => std::ptr::null_mut(),
    }
}

fn decode_internal(
    handle: &mut SymphoniaFlacHandle,
    input: &[u8],
    out_buf: &mut [u8],
    out_len_bytes: &mut usize,
    output_float: bool,
) -> i32 {
    let packet = Packet::new_from_slice(0, 0, 0, input);

    match handle.decoder.decode(&packet) {
        Ok(decoded) => {
            let num_channels = decoded.spec().channels.count();
            let Some(total_samples) = decoded.frames().checked_mul(num_channels) else {
                return ERROR_MALFORMED;
            };

            if output_float {
                let Some(required_bytes) = total_samples.checked_mul(4) else {
                    return ERROR_MALFORMED;
                };
                if out_buf.len() < required_bytes {
                    return ERROR_BUFFER_TOO_SMALL;
                }
                // SAFETY: The output buffer is allocated by C++ and its size is verified.
                // Reinterpreting [u8] as [f32] is always valid.
                let (prefix, floats, suffix) =
                    unsafe { out_buf[..required_bytes].align_to_mut::<f32>() };
                if !prefix.is_empty() || !suffix.is_empty() {
                    return ERROR_MALFORMED;
                }

                if !interleave_and_scale_f32(decoded, floats) {
                    return ERROR_MALFORMED;
                }
                *out_len_bytes = required_bytes;
            } else {
                let Some(required_bytes) = total_samples.checked_mul(2) else {
                    return ERROR_MALFORMED;
                };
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

                if !interleave_and_scale_i16(decoded, shorts) {
                    return ERROR_MALFORMED;
                }
                *out_len_bytes = required_bytes;
            }
            OK
        }
        Err(_) => ERROR_MALFORMED,
    }
}

/// Decodes a single FLAC frame.
///
/// # Safety
///
/// * `handle` must be a valid pointer returned by `symphonia_flac_decoder_create`.
/// * `input_ptr` must point to a valid buffer of `input_len` bytes.
/// * `out_ptr` must point to a valid, initialized buffer of at least `out_len_bytes` bytes.
/// * `out_ptr` must be properly aligned for `i16` (if `output_float` is false) or `f32` (if `output_float` is true).
/// * `out_len_bytes` must be a valid pointer to a `usize`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn symphonia_flac_decoder_decode(
    handle: *mut SymphoniaFlacHandle,
    input_ptr: *const u8,
    input_len: usize,
    out_ptr: *mut u8,
    out_len_bytes: *mut usize,
    output_float: bool,
) -> i32 {
    if handle.is_null() || input_ptr.is_null() || out_ptr.is_null() || out_len_bytes.is_null() {
        return ERROR_MALFORMED;
    }

    // SAFETY: handle is verified to be non-null. The caller must ensure it is a valid pointer.
    let handle = unsafe { &mut *handle };

    // SAFETY: input_ptr is verified to be non-null. The caller must ensure it is a valid pointer for input_len bytes.
    let input = unsafe { std::slice::from_raw_parts(input_ptr, input_len) };

    // SAFETY: out_len_bytes is verified to be non-null. The caller must ensure it is a valid pointer.
    let out_len = unsafe { *out_len_bytes };

    // SAFETY: out_ptr is verified to be non-null. The caller must ensure it is a valid pointer for out_len bytes and initialized.
    let out_buf = unsafe { std::slice::from_raw_parts_mut(out_ptr, out_len) };

    let mut new_out_len = out_len;
    let result = decode_internal(handle, input, out_buf, &mut new_out_len, output_float);

    // SAFETY: out_len_bytes is verified to be non-null. The caller must ensure it is a valid pointer.
    unsafe {
        *out_len_bytes = new_out_len;
    }

    result
}

/// Resets the decoder state.
///
/// # Safety
///
/// * `handle` must be a valid pointer returned by `symphonia_flac_decoder_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn symphonia_flac_decoder_reset(handle: *mut SymphoniaFlacHandle) {
    if !handle.is_null() {
        // SAFETY: handle is verified to be non-null. The caller must ensure it is a valid pointer.
        let handle = unsafe { &mut *handle };
        handle.decoder.reset();
    }
}

/// Frees the decoder.
///
/// # Safety
///
/// * `handle` must be a valid pointer returned by `symphonia_flac_decoder_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn symphonia_flac_decoder_free(handle: *mut SymphoniaFlacHandle) {
    if !handle.is_null() {
        // SAFETY: handle was returned by Box::into_raw in symphonia_flac_decoder_create.
        // It is non-null and was not previously freed.
        unsafe {
            drop(Box::from_raw(handle));
        }
    }
}

fn interleave_and_scale_i16(decoded: AudioBufferRef<'_>, out: &mut [i16]) -> bool {
    if let AudioBufferRef::S32(buf) = decoded {
        let n_channels = buf.spec().channels.count();
        let n_frames = buf.frames();
        let n_samples = n_frames * n_channels;

        match n_channels {
            1 => {
                let chan = buf.chan(0);
                for (d, &s) in out[..n_frames].iter_mut().zip(chan) {
                    *d = (s >> 16) as i16;
                }
            }
            2 => {
                let l_chan = buf.chan(0);
                let r_chan = buf.chan(1);
                for ((&l, &r), d) in
                    l_chan.iter().zip(r_chan).zip(out[..n_samples].chunks_exact_mut(2))
                {
                    d[0] = (l >> 16) as i16;
                    d[1] = (r >> 16) as i16;
                }
            }
            _ => {
                for f in 0..n_frames {
                    for c in 0..n_channels {
                        // SAFETY: We verified that the output buffer is large enough for all samples.
                        unsafe {
                            *out.get_unchecked_mut(f * n_channels + c) =
                                (buf.chan(c).get_unchecked(f) >> 16) as i16;
                        }
                    }
                }
            }
        }
        true
    } else {
        false
    }
}

fn interleave_and_scale_f32(decoded: AudioBufferRef<'_>, out: &mut [f32]) -> bool {
    if let AudioBufferRef::S32(buf) = decoded {
        let n_channels = buf.spec().channels.count();
        let n_frames = buf.frames();
        let n_samples = n_frames * n_channels;

        match n_channels {
            1 => {
                const SCALE: f64 = 1.0 / 2147483648.0;
                let chan = buf.chan(0);
                for (d, &s) in out[..n_frames].iter_mut().zip(chan) {
                    *d = (s as f64 * SCALE) as f32;
                }
            }
            2 => {
                const SCALE: f64 = 1.0 / 2147483648.0;
                let l_chan = buf.chan(0);
                let r_chan = buf.chan(1);
                for ((&l, &r), d) in
                    l_chan.iter().zip(r_chan).zip(out[..n_samples].chunks_exact_mut(2))
                {
                    d[0] = (l as f64 * SCALE) as f32;
                    d[1] = (r as f64 * SCALE) as f32;
                }
            }
            _ => {
                const SCALE: f64 = 1.0 / 2147483648.0;
                for f in 0..n_frames {
                    for c in 0..n_channels {
                        // SAFETY: We verified that the output buffer is large enough for all samples.
                        unsafe {
                            *out.get_unchecked_mut(f * n_channels + c) =
                                (*buf.chan(c).get_unchecked(f) as f64 * SCALE) as f32;
                        }
                    }
                }
            }
        }
        true
    } else {
        false
    }
}
