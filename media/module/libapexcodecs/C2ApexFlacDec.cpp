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

#define LOG_TAG "C2ApexFlacDec"
#include "C2ApexFlacDec.h"

#include <C2PlatformSupport.h>
#include <SimpleC2Interface.h>
#include <inttypes.h>
#include <log/log.h>
#include <math.h>
#include <media/stagefright/MediaErrors.h>
#include <media/stagefright/foundation/MediaDefs.h>
#include <sys/mman.h>
#include <util/C2InterfaceHelper.h>

#include <algorithm>
#include <array>
#include <numeric>

#include "FLACDecoderSymphonia.h"

namespace android {

namespace {
constexpr char COMPONENT_NAME[] = "c2.android.inproc.flac.decoder";
constexpr size_t kMaxBlockSize = 4096;
constexpr size_t kMaxChannels = 8;
}  // namespace

class C2ApexFlacDec::IntfImpl : public SimpleInterface<void>::BaseParams {
public:
    explicit IntfImpl(const std::shared_ptr<C2ReflectorHelper> &helper)
        : SimpleInterface<void>::BaseParams(helper, COMPONENT_NAME, C2Component::KIND_DECODER,
                                            C2Component::DOMAIN_AUDIO, MEDIA_MIMETYPE_AUDIO_FLAC) {
        noPrivateBuffers();
        noInputReferences();
        noOutputReferences();
        noInputLatency();
        noTimeStretch();

        addParameter(DefineParam(mAttrib, C2_PARAMKEY_COMPONENT_ATTRIBUTES)
                             .withConstValue(new C2ComponentAttributesSetting(
                                     C2Component::ATTRIB_IS_TEMPORAL))
                             .build());

        addParameter(DefineParam(mSampleRate, C2_PARAMKEY_SAMPLE_RATE)
                             .withDefault(new C2StreamSampleRateInfo::output(0u, 44100))
                             .withFields({C2F(mSampleRate, value).inRange(1, 655350)})
                             .withSetter((Setter<decltype(*mSampleRate)>::StrictValueWithNoDeps))
                             .build());

        addParameter(DefineParam(mChannelCount, C2_PARAMKEY_CHANNEL_COUNT)
                             .withDefault(new C2StreamChannelCountInfo::output(0u, 1))
                             .withFields({C2F(mChannelCount, value).inRange(1, 8)})
                             .withSetter(Setter<decltype(*mChannelCount)>::StrictValueWithNoDeps)
                             .build());

        addParameter(DefineParam(mBitrate, C2_PARAMKEY_BITRATE)
                             .withDefault(new C2StreamBitrateInfo::input(0u, 768000))
                             .withFields({C2F(mBitrate, value).inRange(1, 21000000)})
                             .withSetter(Setter<decltype(*mBitrate)>::NonStrictValueWithNoDeps)
                             .build());

        addParameter(DefineParam(mInputMaxBufSize, C2_PARAMKEY_INPUT_MAX_BUFFER_SIZE)
                             .withConstValue(new C2StreamMaxBufferSizeInfo::input(0u, 32768))
                             .build());

        addParameter(
                DefineParam(mPcmEncodingInfo, C2_PARAMKEY_PCM_ENCODING)
                        .withDefault(new C2StreamPcmEncodingInfo::output(0u, C2Config::PCM_16))
                        .withFields({C2F(mPcmEncodingInfo, value)
                                             .oneOf({C2Config::PCM_16, C2Config::PCM_FLOAT})})
                        .withSetter((Setter<decltype(*mPcmEncodingInfo)>::StrictValueWithNoDeps))
                        .build());
    }

    int32_t getPcmEncodingInfo() const { return mPcmEncodingInfo->value; }

private:
    std::shared_ptr<C2StreamSampleRateInfo::output> mSampleRate;
    std::shared_ptr<C2StreamChannelCountInfo::output> mChannelCount;
    std::shared_ptr<C2StreamBitrateInfo::input> mBitrate;
    std::shared_ptr<C2StreamMaxBufferSizeInfo::input> mInputMaxBufSize;
    std::shared_ptr<C2StreamPcmEncodingInfo::output> mPcmEncodingInfo;
    std::shared_ptr<C2ComponentAttributesSetting> mAttrib;
};

C2ApexFlacDec::C2ApexFlacDec(const std::shared_ptr<IntfImpl> &intfImpl)
    : mConfigurable(std::make_unique<::android::apexcodecs::ApexConfigurableImpl>(
              std::make_shared<SimpleC2Interface<IntfImpl>>(COMPONENT_NAME, 0, intfImpl))),
      mIntf(intfImpl),
      mFLACDecoder(nullptr),
      mSignalledError(false),
      mSignalledOutputEos(false),
      mHasStreamInfo(false),
      mInputBufferCount(0),
      mCurrentTimestampUs(0),
      mCurrentFrameIndex(0),
      mLastEmittedTimestampUs(0) {}

C2ApexFlacDec::~C2ApexFlacDec() {
    mFLACDecoder.reset();
}

std::unique_ptr<::android::apexcodecs::ApexComponentIntf> C2ApexFlacDec::Create(
        const std::shared_ptr<C2ReflectorHelper> &helper) {
    return std::make_unique<C2ApexFlacDec>(std::make_shared<IntfImpl>(helper));
}

std::shared_ptr<C2Component::Traits> C2ApexFlacDec::MakeTraits() {
    std::shared_ptr<C2Component::Traits> traits = std::make_shared<C2Component::Traits>();
    traits->name = COMPONENT_NAME;
    traits->domain = C2Component::DOMAIN_AUDIO;
    traits->kind = C2Component::KIND_DECODER;
    traits->rank = 255;
    traits->mediaType = MEDIA_MIMETYPE_AUDIO_FLAC;
    traits->owner = "__ApexCodecs__";
    return traits;
}

void *C2ApexFlacDec::Map(void *addr, size_t size, int prot, int flags, int fd, off_t offset) {
    return ::mmap(addr, size, prot, flags, fd, offset);
}

int C2ApexFlacDec::Unmap(void *addr, size_t size) {
    return ::munmap(addr, size);
}

ApexCodec_Status C2ApexFlacDec::start() {
    return initDecoder();
}

ApexCodec_Status C2ApexFlacDec::flush() {
    if (mFLACDecoder) mFLACDecoder->flush();
    mSignalledError = false;
    mSignalledOutputEos = false;
    mPendingTimestamps = {};
    return APEXCODEC_STATUS_OK;
}

ApexCodec_Status C2ApexFlacDec::reset() {
    mFLACDecoder.reset();
    return initDecoder();
}

std::unique_ptr<::android::apexcodecs::ApexConfigurableIntf> C2ApexFlacDec::getConfigurable() {
    return std::move(mConfigurable);
}

template <typename... Args>
static bool AppendParamsToVector(std::vector<uint8_t> *configUpdate, Args... paramsArg) {
    constexpr size_t PARAMS_ALIGNMENT = 8;
    if (!configUpdate) return false;
    std::array<C2Param *, sizeof...(Args)> params{static_cast<C2Param *>(paramsArg)...};
    if (params.size() == 0) return false;
    size_t offset = (configUpdate->size() + PARAMS_ALIGNMENT - 1) & ~(PARAMS_ALIGNMENT - 1);
    size_t size = offset;
    for (const C2Param *param : params) {
        if (!param || !(*param)) return false;
        size = (size + param->size() + PARAMS_ALIGNMENT - 1) & ~(PARAMS_ALIGNMENT - 1);
    }
    configUpdate->resize(size);
    for (const C2Param *param : params) {
        memcpy(configUpdate->data() + offset, param, param->size());
        offset = (offset + param->size() + PARAMS_ALIGNMENT - 1) & ~(PARAMS_ALIGNMENT - 1);
    }
    return true;
}

ApexCodec_Status C2ApexFlacDec::process(const ApexCodec_Buffer *input, ApexCodec_Buffer *output,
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
        if (input->getLinearBuffer(&inLinearBuffer) == APEXCODEC_STATUS_OK) {
            inSize = inLinearBuffer.size;
        }
    }

    bool eos = (inFlags & APEXCODEC_FLAG_END_OF_STREAM) != 0;
    bool codecConfig = (inFlags & APEXCODEC_FLAG_CODEC_CONFIG) != 0;

    ALOGI("process: frameIndex=%" PRIu64 ", timestamp=%" PRIu64
          ", inSize=%zu, codecConfig=%d,"
          "eos=%d",
          frameIndex, timestamp, inSize, codecConfig, eos);

    if (inSize == 0) {
        if (eos) {
            mSignalledOutputEos = true;
            output->setBufferInfo(APEXCODEC_FLAG_END_OF_STREAM, frameIndex, timestamp);
        } else {
            output->setBufferInfo(ApexCodec_BufferFlags(0), frameIndex, timestamp);
            ALOGI("process: empty non-EOS buffer, emitted incomplete event");
        }
        return APEXCODEC_STATUS_OK;
    }

    if (mInputBufferCount == 0 && !codecConfig) {
        codecConfig = true;
    }

    const uint8_t *inData = inLinearBuffer.data;
    if (codecConfig) {
        if (mHasStreamInfo) {
            output->setBufferInfo(ApexCodec_BufferFlags(0), frameIndex, timestamp);
            *consumed = inSize;
            ALOGI("process: ignored CSD re-submission, emitted complete event");
            return APEXCODEC_STATUS_OK;
        }
        status_t decoderErr = mFLACDecoder->parseMetadata(inData, inSize);
        if (decoderErr != OK && decoderErr != WOULD_BLOCK) {
            mSignalledError = true;
            return APEXCODEC_STATUS_CORRUPTED;
        }

        mInputBufferCount++;
        *consumed = inSize;

        if (decoderErr != WOULD_BLOCK) {
            mStreamInfo = mFLACDecoder->getStreamInfo();
            if (mStreamInfo.sample_rate && mStreamInfo.max_blocksize && mStreamInfo.channels) {
                mHasStreamInfo = true;
                C2StreamSampleRateInfo::output sampleRateInfo(0u, mStreamInfo.sample_rate);
                C2StreamChannelCountInfo::output channelCountInfo(0u, mStreamInfo.channels);
                std::vector<std::unique_ptr<C2SettingResult>> failures;
                mIntf->config({&sampleRateInfo, &channelCountInfo}, C2_MAY_BLOCK, &failures);
                std::vector<uint8_t> configUpdate;
                AppendParamsToVector(&configUpdate, &sampleRateInfo, &channelCountInfo);
                output->setOwnedConfigUpdates(std::move(configUpdate));
            }
        }
        if (eos) {
            mSignalledOutputEos = true;
            output->setBufferInfo(APEXCODEC_FLAG_END_OF_STREAM, frameIndex, timestamp);
        } else {
            output->setBufferInfo(ApexCodec_BufferFlags(0), frameIndex, timestamp);
        }
        ALOGI("process: config return early, flag=INCOMPLETE");
        return APEXCODEC_STATUS_OK;
    }

    if (mPendingTimestamps.empty() || mPendingTimestamps.back().second != frameIndex) {
        mPendingTimestamps.emplace(timestamp, frameIndex);
    }

    const bool outputFloat = mIntf->getPcmEncodingInfo() == C2Config::PCM_FLOAT;
    const size_t sampleSize = outputFloat ? sizeof(float) : sizeof(short);
    size_t outSize = mHasStreamInfo ? mStreamInfo.max_blocksize * mStreamInfo.channels * sampleSize
                                    : kMaxBlockSize * kMaxChannels * sampleSize;

    ApexCodec_LinearBuffer outLinearBuffer;
    if (output->getLinearBuffer(&outLinearBuffer) != APEXCODEC_STATUS_OK ||
        outLinearBuffer.size < outSize) {
        std::vector<uint8_t> configUpdate;
        C2StreamMaxBufferSizeInfo::output outBufSizeInfo(0u, outSize);
        AppendParamsToVector(&configUpdate, &outBufSizeInfo);
        output->setOwnedConfigUpdates(std::move(configUpdate));
        ALOGD("C2ApexFlacDec::process: Output buffer empty or too small, requested re-negotiation"
              " size %zu",
              outSize);
        return APEXCODEC_STATUS_NO_MEMORY;
    }

    size_t decodedSize = outLinearBuffer.size;
    status_t decoderErr = mFLACDecoder->decodeOneFrame(inData, inSize, outLinearBuffer.data,
                                                       &decodedSize, outputFloat);
    if (decoderErr != OK) {
        mSignalledError = true;
        return APEXCODEC_STATUS_CORRUPTED;
    }

    mInputBufferCount++;
    *consumed = inSize;
    *produced = decodedSize;

    if (*produced > 0 && !mPendingTimestamps.empty()) {
        mCurrentTimestampUs = mPendingTimestamps.front().first;
        mCurrentFrameIndex = mPendingTimestamps.front().second;
        mPendingTimestamps.pop();
    }

    ApexCodec_BufferFlags outFlags = (ApexCodec_BufferFlags)0;
    if (eos && mPendingTimestamps.empty()) {
        mSignalledOutputEos = true;
        outFlags = APEXCODEC_FLAG_END_OF_STREAM;

        if (*produced > 0) {
            outLinearBuffer.size = *produced;
            output->setLinearBuffer(&outLinearBuffer);
        }
        output->setBufferInfo(outFlags, mCurrentFrameIndex, mCurrentTimestampUs);
        mLastEmittedTimestampUs = mCurrentTimestampUs;
        ALOGI("process: emitted EOS timestamp=%" PRIu64, mCurrentTimestampUs);
    } else if (*produced > 0) {
        outLinearBuffer.size = *produced;
        output->setLinearBuffer(&outLinearBuffer);
        output->setBufferInfo((ApexCodec_BufferFlags)0, mCurrentFrameIndex, mCurrentTimestampUs);
        mLastEmittedTimestampUs = mCurrentTimestampUs;
        ALOGI("process: emitted valid frame index=%" PRIu64 ", timestamp=%" PRIu64
              ","
              "produced=%zu",
              mCurrentFrameIndex, mCurrentTimestampUs, *produced);
    } else if (*consumed > 0) {
        output->setBufferInfo(ApexCodec_BufferFlags(0), frameIndex, timestamp);
        ALOGI("process: emitted incomplete frame index=%" PRIu64 ", timestamp=%" PRIu64, frameIndex,
              timestamp);
    }

    return APEXCODEC_STATUS_OK;
}

ApexCodec_Status C2ApexFlacDec::initDecoder() {
    mFLACDecoder.reset();
    // Use Rust backend by default for the inproc component
    mFLACDecoder = FLACDecoderSymphonia::Create();
    if (!mFLACDecoder) {
        mSignalledError = true;
        return APEXCODEC_STATUS_CORRUPTED;
    }

    memset(&mStreamInfo, 0, sizeof(mStreamInfo));
    mHasStreamInfo = false;
    mSignalledError = false;
    mSignalledOutputEos = false;
    mInputBufferCount = 0;
    mPendingTimestamps = {};

    return APEXCODEC_STATUS_OK;
}

}  // namespace android
