/*
 * Copyright (C) 2020 The Android Open Source Project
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

#include "MediaTestHelper.h"

#include <media/MediaCodecBuffer.h>
#include <media/stagefright/MediaCodec.h>
#include <media/stagefright/MediaCodecListWriter.h>

namespace android {

// static
sp<MediaCodec> MediaTestHelper::CreateCodec(
        const AString &name,
        const sp<ALooper> &looper,
        std::function<sp<CodecBase>(const AString &, const char *)> getCodecBase,
        std::function<status_t(const AString &, sp<MediaCodecInfo> *)> getCodecInfo) {
    sp<MediaCodec> codec = new MediaCodec(
            looper, MediaCodec::kNoPid, MediaCodec::kNoUid, getCodecBase, getCodecInfo);
    if (codec->init(name) != OK) {
        return nullptr;
    }
    return codec;
}

// static
void MediaTestHelper::Reclaim(const sp<MediaCodec> &codec, bool force) {
    codec->reclaim(force);
}

// static
sp<ALooper> MediaTestHelper::GetCryptoLooper(const sp<MediaCodec> &codec) {
    return codec->mCryptoLooper;
}

// static
std::shared_ptr<MediaCodecListWriter> MediaTestHelper::CreateCodecListWriter() {
    return std::shared_ptr<MediaCodecListWriter>(new MediaCodecListWriter);
}

// static
void MediaTestHelper::WriteCodecInfos(
        const std::shared_ptr<MediaCodecListWriter> &writer,
        std::vector<sp<MediaCodecInfo>> *codecInfos) {
    writer->writeCodecInfos(codecInfos);
}

// static
void MediaTestHelper::SetLifetimeStartNs(const sp<MediaCodec> &codec, nsecs_t startNs) {
    codec->mLifetimeStartNs = startNs;
}

// static
void MediaTestHelper::SetEncodedPtsUs(
        const sp<MediaCodec> &codec, int64_t earliestUs, int64_t latestUs) {
    codec->mEarliestEncodedPtsUs = earliestUs;
    codec->mLatestEncodedPtsUs = latestUs;
    // Setting mBytesEncoded to a non-zero value is required to trigger the
    // video encode metric calculations inside updateMediametrics().
    codec->mBytesEncoded = 100;
}

// static
void MediaTestHelper::PushInputBuffer(const sp<MediaCodec> &codec, size_t index,
                                      const sp<MediaCodecBuffer> &buffer) {
    Mutex::Autolock al(codec->mBufferLock);
    if (codec->mPortBuffers[MediaCodec::kPortIndexInput].size() <= index) {
        codec->mPortBuffers[MediaCodec::kPortIndexInput].resize(index + 1);
    }
    codec->mPortBuffers[MediaCodec::kPortIndexInput][index].mData = buffer;
    codec->mPortBuffers[MediaCodec::kPortIndexInput][index].mOwnedByClient = false;
    codec->mAvailPortBuffers[MediaCodec::kPortIndexInput].push_back(index);
}

// static
void MediaTestHelper::PushOutputBuffer(const sp<MediaCodec> &codec, size_t index,
                                       const sp<MediaCodecBuffer> &buffer) {
    Mutex::Autolock al(codec->mBufferLock);
    if (codec->mPortBuffers[MediaCodec::kPortIndexOutput].size() <= index) {
        codec->mPortBuffers[MediaCodec::kPortIndexOutput].resize(index + 1);
    }
    codec->mPortBuffers[MediaCodec::kPortIndexOutput][index].mData = buffer;
    codec->mPortBuffers[MediaCodec::kPortIndexOutput][index].mOwnedByClient = false;
    codec->mAvailPortBuffers[MediaCodec::kPortIndexOutput].push_back(index);
}

// static
void MediaTestHelper::OnInputBufferAvailable(const sp<MediaCodec> &codec) {
    codec->onInputBufferAvailable();
}

// static
void MediaTestHelper::OnOutputBufferAvailable(const sp<MediaCodec> &codec) {
    codec->onOutputBufferAvailable();
}

}  // namespace android
