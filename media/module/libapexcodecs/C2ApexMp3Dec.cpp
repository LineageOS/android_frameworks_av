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

// #define LOG_NDEBUG 0
#define LOG_TAG "C2ApexMp3Dec"
#include "C2ApexMp3Dec.h"

#include <C2PlatformSupport.h>
#include <SimpleC2Interface.h>
#include <log/log.h>
#include <media/stagefright/foundation/MediaDefs.h>
#include <sys/mman.h>

#include "Mp3DecoderSymphonia.h"

namespace android {

namespace {
// minor edit to trace adevice status tracking
constexpr char COMPONENT_NAME[] = "c2.android.inproc.mp3.decoder";
constexpr size_t kMaxOutputBufferSize = 8192 * 4;
}  // namespace

class C2ApexMp3Dec::IntfImpl : public SimpleInterface<void>::BaseParams {
public:
    explicit IntfImpl(const std::shared_ptr<C2ReflectorHelper> &helper)
        : SimpleInterface<void>::BaseParams(helper, COMPONENT_NAME, C2Component::KIND_DECODER,
                                            C2Component::DOMAIN_AUDIO, MEDIA_MIMETYPE_AUDIO_MPEG) {
        noPrivateBuffers();
        noInputReferences();
        noOutputReferences();
        noInputLatency();
        noTimeStretch();

        addParameter(DefineParam(mSampleRate, C2_PARAMKEY_SAMPLE_RATE)
                             .withDefault(new C2StreamSampleRateInfo::output(0u, 44100))
                             .withFields({C2F(mSampleRate, value)
                                                  .oneOf({8000, 11025, 12000, 16000, 22050, 24000,
                                                          32000, 44100, 48000})})
                             .withSetter((Setter<decltype(*mSampleRate)>::StrictValueWithNoDeps))
                             .build());

        addParameter(DefineParam(mChannelCount, C2_PARAMKEY_CHANNEL_COUNT)
                             .withDefault(new C2StreamChannelCountInfo::output(0u, 2))
                             .withFields({C2F(mChannelCount, value).inRange(1, 2)})
                             .withSetter(Setter<decltype(*mChannelCount)>::StrictValueWithNoDeps)
                             .build());

        addParameter(DefineParam(mInputMaxBufSize, C2_PARAMKEY_INPUT_MAX_BUFFER_SIZE)
                             .withConstValue(new C2StreamMaxBufferSizeInfo::input(0u, 8192))
                             .build());

        addParameter(
                DefineParam(mActualOutputDelay, C2_PARAMKEY_OUTPUT_DELAY)
                        .withDefault(new C2PortActualDelayTuning::output(1u))
                        .withFields({C2F(mActualOutputDelay, value).inRange(0, 10)})
                        .withSetter(Setter<decltype(*mActualOutputDelay)>::StrictValueWithNoDeps)
                        .build());
    }

private:
    std::shared_ptr<C2StreamSampleRateInfo::output> mSampleRate;
    std::shared_ptr<C2StreamChannelCountInfo::output> mChannelCount;
    std::shared_ptr<C2StreamMaxBufferSizeInfo::input> mInputMaxBufSize;
    std::shared_ptr<C2PortActualDelayTuning::output> mActualOutputDelay;
};

C2ApexMp3Dec::C2ApexMp3Dec(const std::shared_ptr<IntfImpl> &intfImpl)
    : mConfigurable(std::make_unique<::android::apexcodecs::ApexConfigurableImpl>(
              std::make_shared<SimpleC2Interface<IntfImpl>>(COMPONENT_NAME, 0, intfImpl))),
      mIntf(intfImpl),
      mMp3Decoder(nullptr),
      mSignalledError(false),
      mSignalledOutputEos(false),
      mLastEmittedTimestampUs(0),
      mInputBufferCount(0),
      mProcessedSamples(0),
      mAnchorTimeStamp(0),
      mIsFirst(true),
      mDiscardDelay(true) {}

C2ApexMp3Dec::~C2ApexMp3Dec() {
    mMp3Decoder.reset();
}

std::unique_ptr<::android::apexcodecs::ApexComponentIntf> C2ApexMp3Dec::Create(
        const std::shared_ptr<C2ReflectorHelper> &helper) {
    return std::make_unique<C2ApexMp3Dec>(std::make_shared<IntfImpl>(helper));
}

std::shared_ptr<C2Component::Traits> C2ApexMp3Dec::MakeTraits() {
    std::shared_ptr<C2Component::Traits> traits = std::make_shared<C2Component::Traits>();
    traits->name = COMPONENT_NAME;
    traits->domain = C2Component::DOMAIN_AUDIO;
    traits->kind = C2Component::KIND_DECODER;
    traits->rank = 255;
    traits->mediaType = MEDIA_MIMETYPE_AUDIO_MPEG;
    traits->owner = "__ApexCodecs__";
    return traits;
}

void *C2ApexMp3Dec::Map(void *addr, size_t size, int prot, int flags, int fd, off_t offset) {
    return ::mmap(addr, size, prot, flags, fd, offset);
}

int C2ApexMp3Dec::Unmap(void *addr, size_t size) {
    return ::munmap(addr, size);
}

ApexCodec_Status C2ApexMp3Dec::start() {
    return initDecoder();
}

// Enforce identical reset metrics updates matching FLAC lifecycle parameters
ApexCodec_Status C2ApexMp3Dec::flush() {
    if (mMp3Decoder) {
        mMp3Decoder->reset();
    }
    mSignalledError = false;
    mSignalledOutputEos = false;
    mDiscardDelay = true;
    mIsFirst = true;
    mSkippedBytes = 0;
    mProcessedSamples = 0;
    mAnchorTimeStamp = 0;
    mInputBufferCount = 0;
    return APEXCODEC_STATUS_OK;
}

ApexCodec_Status C2ApexMp3Dec::reset() {
    mMp3Decoder.reset();
    return initDecoder();
}

std::unique_ptr<::android::apexcodecs::ApexConfigurableIntf> C2ApexMp3Dec::getConfigurable() {
    return std::move(mConfigurable);
}

ApexCodec_Status C2ApexMp3Dec::process(const ApexCodec_Buffer *input, ApexCodec_Buffer *output,
                                       size_t *consumed, size_t *produced) {
    if (mSignalledError || mSignalledOutputEos) {
        return APEXCODEC_STATUS_CORRUPTED;
    }
    *consumed = 0;
    *produced = 0;

    ApexCodec_LinearBuffer inLinearBuffer;
    size_t inSize = 0;
    ApexCodec_BufferFlags inFlags = (ApexCodec_BufferFlags)0;
    uint64_t frameIndex = 0, timestamp = 0;

    if (input) {
        input->getBufferInfo(&inFlags, &frameIndex, &timestamp);
        if (mInputBufferCount == 0) {
            mAnchorTimeStamp = timestamp;
        }
        if (input->getLinearBuffer(&inLinearBuffer) == APEXCODEC_STATUS_OK) {
            inSize = inLinearBuffer.size;
        }
    }

    bool eos = (inFlags & APEXCODEC_FLAG_END_OF_STREAM) != 0;
    if (inSize == 0) {
        uint64_t outTimestamp = timestamp;
        size_t producedSize = 0;
        if (mMp3Decoder) {
            uint32_t rate = 0, ch = 0;
            mMp3Decoder->getParams(&rate, &ch);
            if (rate > 0) {
                outTimestamp = mAnchorTimeStamp + (mProcessedSamples * 1000000ll / rate);
            }
        }
        if (eos) {
            mSignalledOutputEos = true;
            output->setBufferInfo(APEXCODEC_FLAG_END_OF_STREAM, frameIndex, outTimestamp);
            ApexCodec_LinearBuffer outLinearBuffer;
            if (mSkippedBytes > 0 &&
                output->getLinearBuffer(&outLinearBuffer) == APEXCODEC_STATUS_OK &&
                outLinearBuffer.size >= mSkippedBytes) {
                memset(outLinearBuffer.data, 0, mSkippedBytes);
                producedSize = mSkippedBytes;
                mSkippedBytes = 0;
                output->setLinearBuffer(&outLinearBuffer);
            }
        } else {
            output->setBufferInfo(ApexCodec_BufferFlags(0), frameIndex, outTimestamp);
        }
        *consumed = 0;
        *produced = producedSize;
        return APEXCODEC_STATUS_OK;
    }

    mInputBufferCount++;
    ApexCodec_LinearBuffer outLinearBuffer;
    if (output->getLinearBuffer(&outLinearBuffer) != APEXCODEC_STATUS_OK ||
        outLinearBuffer.size < kMaxOutputBufferSize) {
        std::vector<uint8_t> configUpdate;
        C2StreamMaxBufferSizeInfo::output outSizeInfo(0u, kMaxOutputBufferSize);
        size_t paramSize = outSizeInfo.size();
        configUpdate.resize(paramSize);
        memcpy(configUpdate.data(), &outSizeInfo, paramSize);
        output->setOwnedConfigUpdates(std::move(configUpdate));
        ALOGD("C2ApexMp3Dec::process: Output buffer empty or too small, requested re-negotiation"
              "size %zu",
              kMaxOutputBufferSize);
        return APEXCODEC_STATUS_NO_MEMORY;
    }

    size_t inOffset = 0;
    Mp3HeaderInfo outHeader;
    memset(&outHeader, 0, sizeof(outHeader));
    while (inOffset + 4 <= inSize) {
        uint32_t headerBits =
                (inLinearBuffer.data[inOffset] << 24) | (inLinearBuffer.data[inOffset + 1] << 16) |
                (inLinearBuffer.data[inOffset + 2] << 8) | (inLinearBuffer.data[inOffset + 3]);
        if (Mp3DecoderSymphonia::parseHeader(headerBits, &outHeader) == 0) {
            break;
        }
        inOffset++;
    }

    size_t outLenBytes = outLinearBuffer.size;
    int32_t status = mMp3Decoder->decode(inLinearBuffer.data + inOffset, inSize - inOffset,
                                         outLinearBuffer.data, &outLenBytes);

    uint32_t rustSampleRate = 44100;
    uint32_t rustChannels = 2;
    mMp3Decoder->getParams(&rustSampleRate, &rustChannels);

    if (status == 0) {
        if (mIsFirst && rustChannels > 0) {
            mIsFirst = false;
            size_t skipBytes = 529 * rustChannels * sizeof(int16_t);
            if (outLenBytes >= skipBytes) {
                memmove(outLinearBuffer.data, outLinearBuffer.data + skipBytes,
                        outLenBytes - skipBytes);
                outLenBytes -= skipBytes;
                mSkippedBytes = skipBytes;
            } else {
                outLenBytes = 0;
            }
        }
    } else {
        memset(outLinearBuffer.data, 0, outLinearBuffer.size);
        outLenBytes = 1152 * (outHeader.channels > 0 ? outHeader.channels : 2) * sizeof(int16_t);
    }

    if (rustSampleRate > 0 && rustChannels > 0) {
        C2StreamSampleRateInfo::output sampleRateInfo(0u, rustSampleRate);
        C2StreamChannelCountInfo::output channelCountInfo(0u, rustChannels);
        std::vector<std::unique_ptr<C2SettingResult>> failures;
        mIntf->config({&sampleRateInfo, &channelCountInfo}, C2_MAY_BLOCK, &failures);
        std::vector<uint8_t> configUpdate;
        size_t size1 = sampleRateInfo.size();
        size_t size2 = channelCountInfo.size();
        configUpdate.resize(size1 + size2);
        memcpy(configUpdate.data(), &sampleRateInfo, size1);
        memcpy(configUpdate.data() + size1, &channelCountInfo, size2);
        output->setOwnedConfigUpdates(std::move(configUpdate));
    }

    if (status == 0 && outHeader.frame_size > 0) {
        *consumed = inOffset + outHeader.frame_size;
    } else {
        *consumed = inSize;
    }

    if (eos && mSkippedBytes > 0) {
        if (outLenBytes + mSkippedBytes <= outLinearBuffer.size) {
            memset(outLinearBuffer.data + outLenBytes, 0, mSkippedBytes);
            outLenBytes += mSkippedBytes;
            mSkippedBytes = 0;
        }
    }

    *produced = outLenBytes;
    if (outLenBytes > 0) {
        output->setLinearBuffer(&outLinearBuffer);
    }

    uint64_t outTimestamp = timestamp;
    if (rustSampleRate > 0 && rustChannels > 0) {
        outTimestamp = mAnchorTimeStamp + (mProcessedSamples * 1000000ll / rustSampleRate);
        mProcessedSamples += (outLenBytes / (rustChannels * sizeof(int16_t)));
    }

    ApexCodec_BufferFlags outFlags = (ApexCodec_BufferFlags)0;
    if (eos) {
        mSignalledOutputEos = true;
        outFlags = APEXCODEC_FLAG_END_OF_STREAM;
    }

    output->setBufferInfo(outFlags, frameIndex, outTimestamp);
    return APEXCODEC_STATUS_OK;
}

ApexCodec_Status C2ApexMp3Dec::initDecoder() {
    mMp3Decoder = Mp3DecoderSymphonia::Create();
    if (!mMp3Decoder) return APEXCODEC_STATUS_NO_MEMORY;
    mSignalledError = false;
    mSignalledOutputEos = false;
    mInputBufferCount = 0;
    mLastEmittedTimestampUs = 0;
    mProcessedSamples = 0;
    mAnchorTimeStamp = 0;
    mIsFirst = true;
    mDiscardDelay = true;
    mSkippedBytes = 0;
    return APEXCODEC_STATUS_OK;
}

}  // namespace android
