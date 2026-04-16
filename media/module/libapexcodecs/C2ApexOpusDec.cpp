/*
 * Copyright (C) 2025 The Android Open Source Project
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

//#define LOG_NDEBUG 0
#define LOG_TAG "C2ApexOpusDec"
#include <android-base/logging.h>

#include <mutex>
#include <signal.h>
#include <span>

#include <android-base/hex.h>
#include <android-base/no_destructor.h>
#include <android_media_codec.h>

#include <apex/ApexCodecs.h>
#include <media/stagefright/foundation/AUtils.h>
#include <media/stagefright/foundation/MediaDefs.h>
#include <media/stagefright/foundation/OpusHeader.h>
#include <SimpleC2Interface.h>

#include "C2ApexOpusDec.h"

extern "C" {
    #include "libopus_lfi_bin_box.h"
    #include <opus.h>
    #include <opus_multistream.h>
}

namespace android::apexcodecs {

namespace {
static const int kRate = 48000;

// Opus uses Vorbis channel mapping, and Vorbis channel mapping specifies
// mappings for up to 8 channels. This information is part of the Vorbis I
// Specification:
// http://www.xiph.org/vorbis/doc/Vorbis_I_spec.html
static const int kMaxChannels = 8;

// Maximum packet size used in Xiph's opusdec.
static const int kMaxOpusOutputPacketSizeSamples = 960 * 6;

// Default audio output channel layout. Used to initialize |stream_map| in
// OpusHeader, and passed to opus_multistream_decoder_create() when the header
// does not contain mapping information. The values are valid only for mono and
// stereo output: Opus streams with more than 2 channels require a stream map.
static const int kMaxChannelsWithDefaultLayout = 2;
static const uint8_t kDefaultOpusChannelLayout[kMaxChannelsWithDefaultLayout] = { 0, 1 };

// Convert nanoseconds to number of samples.
static uint64_t ns_to_samples(uint64_t ns, int rate) {
    return static_cast<double>(ns) * rate / 1000000000;
}

constexpr size_t kMaxOutputBufferSize =
    kMaxOpusOutputPacketSizeSamples * kMaxChannels * sizeof(int16_t);

class LfiAlloc {
public:
    explicit LfiAlloc(size_t size) {
        mPtr = libopus_lfi_bin_box_malloc(size);
    }
    ~LfiAlloc() {
        if (mPtr) {
            libopus_lfi_bin_box_free(mPtr);
        }
    }

    void *get() { return mPtr; }
private:
    void *mPtr;
};

class SandboxInitializer {
public:
    static SandboxInitializer &Get() {
        static ::android::base::NoDestructor<SandboxInitializer> sInstance;
        return *sInstance;
    }

    bool ensure() {
        std::unique_lock lk(mMutex);
        if (mInit) {
            LOG(INFO) << "ensure: sandbox is already initialized";
            return true;
        }
        mInit = libopus_lfi_bin_box_init();
        LOG(INFO) << "ensure: sandbox is" << (mInit ? "" : " not") << " initialized.";
        return mInit;
    }
private:
    SandboxInitializer() : mInit(false) {}

    std::mutex mMutex;
    bool mInit;

    friend class ::android::base::NoDestructor<SandboxInitializer>;
};

}  // namespace

class C2ApexOpusDec::SignalBlocker {
public:
    SignalBlocker() : mTid(gettid()) {
        sigset_t set;
        sigfillset(&set);
        pthread_sigmask(SIG_BLOCK, &set, &mOriginalMask);
        LOG(INFO) << "Blocking signals at thread " << mTid;
    }

    ~SignalBlocker() {
        if (checkThread()) {
            pthread_sigmask(SIG_SETMASK, &mOriginalMask, nullptr);
            LOG(INFO) << "Restoring signals";
        }
    }

    bool checkThread() {
        pid_t currentTid = gettid();
        if (currentTid != mTid) {
            LOG(ERROR) << "Signal blocker thread mismatch! Expected " << mTid
                       << " but actually " << currentTid;
            return false;
        }
        return true;
    }

private:
    sigset_t mOriginalMask;
    pid_t mTid;
};

class C2ApexOpusDec::IntfImpl : public SimpleInterface<void>::BaseParams {
public:
    explicit IntfImpl(const std::shared_ptr<C2ReflectorHelper> &helper)
        : SimpleInterface<void>::BaseParams(
                helper,
                COMPONENT_NAME,
                C2Component::KIND_DECODER,
                C2Component::DOMAIN_AUDIO,
                MEDIA_MIMETYPE_AUDIO_OPUS) {
        noPrivateBuffers();
        noInputReferences();
        noOutputReferences();
        noInputLatency();
        noTimeStretch();
        setDerivedInstance(this);

        addParameter(
                DefineParam(mAttrib, C2_PARAMKEY_COMPONENT_ATTRIBUTES)
                .withConstValue(new C2ComponentAttributesSetting(
                    C2Component::ATTRIB_IS_TEMPORAL))
                .build());

        addParameter(
                DefineParam(mSampleRate, C2_PARAMKEY_SAMPLE_RATE)
                .withDefault(new C2StreamSampleRateInfo::output(0u, 48000))
                .withFields({C2F(mSampleRate, value).inRange(8000, 48000)})
                .withSetter((Setter<decltype(*mSampleRate)>::StrictValueWithNoDeps))
                .build());

        addParameter(
                DefineParam(mChannelCount, C2_PARAMKEY_CHANNEL_COUNT)
                .withDefault(new C2StreamChannelCountInfo::output(0u, 1))
                .withFields({C2F(mChannelCount, value).inRange(1, 8)})
                .withSetter(Setter<decltype(*mChannelCount)>::StrictValueWithNoDeps)
                .build());

        addParameter(
                DefineParam(mBitrate, C2_PARAMKEY_BITRATE)
                .withDefault(new C2StreamBitrateInfo::input(0u, 6000))
                .withFields({C2F(mBitrate, value).inRange(6000, 510000)})
                .withSetter(Setter<decltype(*mBitrate)>::NonStrictValueWithNoDeps)
                .build());

        addParameter(
                DefineParam(mInputMaxBufSize, C2_PARAMKEY_INPUT_MAX_BUFFER_SIZE)
                .withConstValue(new C2StreamMaxBufferSizeInfo::input(0u, 960 * 6))
                .build());
    }

private:
    std::shared_ptr<C2StreamSampleRateInfo::output> mSampleRate;
    std::shared_ptr<C2StreamChannelCountInfo::output> mChannelCount;
    std::shared_ptr<C2StreamBitrateInfo::input> mBitrate;
    std::shared_ptr<C2StreamMaxBufferSizeInfo::input> mInputMaxBufSize;
};

C2ApexOpusDec::C2ApexOpusDec(const std::shared_ptr<IntfImpl> &intfImpl)
    : mConfigurable(std::make_unique<ApexConfigurableImpl>(
            std::make_shared<SimpleC2Interface<IntfImpl>>(COMPONENT_NAME, 0, intfImpl))),
      mIntf(intfImpl),
      mDecoder(nullptr) {
    mInit = SandboxInitializer::Get().ensure();
    initDecoderStates();
}

C2ApexOpusDec::~C2ApexOpusDec() {
    reset();
}

// static
std::unique_ptr<ApexComponentIntf> C2ApexOpusDec::Create(
        const std::shared_ptr<C2ReflectorHelper> &helper) {
    std::unique_ptr comp = std::make_unique<C2ApexOpusDec>(std::make_shared<IntfImpl>(helper));
    if (!comp || !comp->valid()) {
        return nullptr;
    }
    return comp;
}

// static
std::shared_ptr<C2Component::Traits> C2ApexOpusDec::MakeTraits() {
#ifdef ENABLE_APEX_CODECS
        std::shared_ptr<C2Component::Traits> traits = std::make_shared<C2Component::Traits>();
        traits->name        = C2ApexOpusDec::COMPONENT_NAME;
        traits->domain      = C2Component::DOMAIN_AUDIO;
        traits->kind        = C2Component::KIND_DECODER;
        traits->rank        = 16;
        traits->mediaType   = MEDIA_MIMETYPE_AUDIO_OPUS;
        traits->owner       = "__ApexCodecs__";
        return traits;
#else
        return nullptr;
#endif
}


// static
void *C2ApexOpusDec::Map(void *addr, size_t size, int prot, int flags, int fd, off_t offset) {
    return ::libopus_lfi_bin_box_mmap(addr, size, prot, flags, fd, offset);
}

// static
int C2ApexOpusDec::Unmap(void *addr, size_t size) {
    return ::libopus_lfi_bin_box_munmap(addr, size);
}

void C2ApexOpusDec::initDecoderStates() {
    memset(&mHeader, 0, sizeof(mHeader));
    mCodecDelay = 0;
    mSeekPreRoll = 0;
    mSamplesToDiscard = 0;
    mInputBufferCount = 0;
    mSignalledError = false;
    mSignalledOutputEos = false;
}

ApexCodec_Status C2ApexOpusDec::start() {
    if (!mInit) {
        return APEXCODEC_STATUS_NO_INIT;
    }
    initDecoderStates();
    return APEXCODEC_STATUS_OK;
}

ApexCodec_Status C2ApexOpusDec::flush() {
    LOG(VERBOSE) << "flush";
    if (!mInit) {
        return APEXCODEC_STATUS_NO_INIT;
    }
    if (mDecoder) {
        if (mSignalBlocker) {
            mSignalBlocker->checkThread();
        } else {
            mSignalBlocker = std::make_unique<SignalBlocker>();
        }
        LFI_CALL(opus_multistream_decoder_ctl, mDecoder, OPUS_RESET_STATE);
        mSamplesToDiscard = mSeekPreRoll;
        mSignalledOutputEos = false;
    }
    return APEXCODEC_STATUS_OK;
}

ApexCodec_Status C2ApexOpusDec::reset() {
    if (!mInit) {
        return APEXCODEC_STATUS_NO_INIT;
    }
    if (mDecoder) {
        if (mSignalBlocker) {
            mSignalBlocker->checkThread();
        } else {
            mSignalBlocker = std::make_unique<SignalBlocker>();
        }
        LFI_CALL(opus_multistream_decoder_destroy, mDecoder);
        mDecoder = nullptr;
    }
    initDecoderStates();
    mSignalBlocker.reset();
    return APEXCODEC_STATUS_OK;
}

std::unique_ptr<ApexConfigurableIntf> C2ApexOpusDec::getConfigurable() {
    return std::move(mConfigurable);
}

ApexCodec_Status C2ApexOpusDec::process(
        const ApexCodec_Buffer *input,
        ApexCodec_Buffer *output,
        size_t *consumed,
        size_t *produced) {
    if (!mInit) {
        return APEXCODEC_STATUS_NO_INIT;
    }
    if (__builtin_available(android 36, *)) {
        if (mSignalBlocker) {
            mSignalBlocker->checkThread();
        } else {
            mSignalBlocker = std::make_unique<SignalBlocker>();
        }
        *consumed = 0;
        *produced = 0;
        ApexCodec_BufferFlags flags;
        uint64_t frameIndex;
        uint64_t timestamp;
        ApexCodec_Status err = ApexCodec_Buffer_getBufferInfo(
                const_cast<ApexCodec_Buffer *>(input), &flags, &frameIndex, &timestamp);
        if (err != APEXCODEC_STATUS_OK) {
            LOG(ERROR) << "process: getting buffer info from input failed: " << err;
            return err;
        }
        bool eos = (flags & APEXCODEC_FLAG_END_OF_STREAM) != 0;
        size_t inOffset = 0u;
        size_t inSize = 0u;
        ApexCodec_LinearBuffer inputBuffer = { nullptr, 0 };
        if (ApexCodec_Buffer_getType(
                const_cast<ApexCodec_Buffer *>(input)) == APEXCODEC_BUFFER_TYPE_LINEAR) {
            ApexCodec_Buffer_getLinearBuffer(
                    const_cast<ApexCodec_Buffer *>(input), &inputBuffer);
            inSize = inputBuffer.size;
        }
        if (inSize == 0) {
            if (eos) {
                mSignalledOutputEos = true;
                LOG(VERBOSE) << "signalled EOS";
            }
            ApexCodec_Buffer_setBufferInfo(
                    output,
                    mSignalledOutputEos ? APEXCODEC_FLAG_END_OF_STREAM
                                        : ApexCodec_BufferFlags(0),
                    frameIndex,
                    timestamp);
            return APEXCODEC_STATUS_OK;
        }

        LOG(VERBOSE) << "in buffer attr. size " << inSize << " timestamp "
            << (int)timestamp << " frameindex " << (int)frameIndex;
        const uint8_t *data = inputBuffer.data;
        if (mInputBufferCount < 3) {
            if (mInputBufferCount == 0) {
                size_t opusHeadSize = 0;
                size_t codecDelayBufSize = 0;
                size_t seekPreRollBufSize = 0;
                void *opusHeadBuf = NULL;
                void *codecDelayBuf = NULL;
                void *seekPreRollBuf = NULL;

                if (!GetOpusHeaderBuffers(data, inSize, &opusHeadBuf,
                                        &opusHeadSize, &codecDelayBuf,
                                        &codecDelayBufSize, &seekPreRollBuf,
                                        &seekPreRollBufSize)) {
                    LOG(ERROR) << __func__ << " encountered error in GetOpusHeaderBuffers";
                    mSignalledError = true;
                    return APEXCODEC_STATUS_CORRUPTED;
                }

                if (!ParseOpusHeader((uint8_t *)opusHeadBuf, opusHeadSize, &mHeader)) {
                    LOG(ERROR) << __func__ << " Encountered error while Parsing Opus Header.";
                    mSignalledError = true;
                    return APEXCODEC_STATUS_CORRUPTED;
                }
                LfiAlloc lfiChannelMapping(kMaxChannels * sizeof(uint8_t));
                uint8_t *channel_mapping = (uint8_t *)lfiChannelMapping.get();
                if (!channel_mapping) {
                    LOG(ERROR) << __func__
                               << " failed to allocate memory in sandbox for channel_mapping";
                    mSignalledError = true;
                    return APEXCODEC_STATUS_CORRUPTED;
                }
                memset(channel_mapping, 0, kMaxChannels);
                if (mHeader.channels <= kMaxChannelsWithDefaultLayout) {
                    memcpy(channel_mapping,
                        kDefaultOpusChannelLayout,
                        kMaxChannelsWithDefaultLayout);
                } else {
                    memcpy(channel_mapping,
                        mHeader.stream_map,
                        mHeader.channels);
                }
                LfiAlloc lfiStatus(sizeof(int));
                int *status = (int *)lfiStatus.get();
                if (!status) {
                    LOG(ERROR) << __func__ << " failed to allocate memory in sandbox for status";
                    mSignalledError = true;
                    return APEXCODEC_STATUS_CORRUPTED;
                }
                *status = OPUS_INVALID_STATE;
                mDecoder = LFI_CALL(opus_multistream_decoder_create,
                                    kRate,
                                    mHeader.channels,
                                    mHeader.num_streams,
                                    mHeader.num_coupled,
                                    channel_mapping,
                                    status);
                if (!mDecoder || *status != OPUS_OK) {
                    LOG(ERROR) << "opus_multistream_decoder_create failed status = "
                               << LFI_CALL(opus_strerror, *status);
                    mSignalledError = true;
                    return APEXCODEC_STATUS_CORRUPTED;
                }
                *status = LFI_CALL(opus_multistream_decoder_ctl,
                                  mDecoder,
                                  OPUS_SET_GAIN(mHeader.gain_db));
                if (*status != OPUS_OK) {
                    LOG(ERROR) << "Failed to set OPUS header gain; status = "
                               << LFI_CALL(opus_strerror, *status);
                    mSignalledError = true;
                    return APEXCODEC_STATUS_CORRUPTED;
                }

                if (codecDelayBuf && codecDelayBufSize == sizeof(uint64_t)) {
                    uint64_t value;
                    memcpy(&value, codecDelayBuf, sizeof(uint64_t));
                    mCodecDelay = ns_to_samples(value, kRate);
                    mSamplesToDiscard = mCodecDelay;
                    ++mInputBufferCount;
                }
                if (seekPreRollBuf && seekPreRollBufSize == sizeof(uint64_t)) {
                    uint64_t value;
                    memcpy(&value, seekPreRollBuf, sizeof(uint64_t));
                    mSeekPreRoll = ns_to_samples(value, kRate);
                    ++mInputBufferCount;
                }
            } else {
                if (inSize < 8) {
                    LOG(ERROR) << "Input sample size is too small.";
                    mSignalledError = true;
                    return APEXCODEC_STATUS_CORRUPTED;
                }
                int64_t samples = ns_to_samples( *(reinterpret_cast<int64_t*>
                                (const_cast<uint8_t *> (data))), kRate);
                if (mInputBufferCount == 1) {
                    mCodecDelay = samples;
                    mSamplesToDiscard = mCodecDelay;
                }
                else {
                    mSeekPreRoll = samples;
                }
            }

            std::vector<uint8_t> configUpdate;
            ++mInputBufferCount;
            if (mInputBufferCount == 3) {
                LOG(INFO) << "Configuring decoder: " << kRate << " Hz, "
                          << mHeader.channels << " channels";
                C2StreamSampleRateInfo::output sampleRateInfo(0u, kRate);
                C2StreamChannelCountInfo::output channelCountInfo(0u, mHeader.channels);
                std::vector<std::unique_ptr<C2SettingResult>> failures;
                c2_status_t err = mIntf->config(
                        { &sampleRateInfo, &channelCountInfo },
                        C2_MAY_BLOCK,
                        &failures);
                if (err == C2_OK) {
                    AppendParamsToVector(&configUpdate, &sampleRateInfo, &channelCountInfo);
                    output->setOwnedConfigUpdates(std::move(configUpdate));
                } else {
                    LOG(ERROR) << "Config Update failed";
                    mSignalledError = true;
                    return APEXCODEC_STATUS_CORRUPTED;
                }
            }
            if (eos) {
                mSignalledOutputEos = true;
                LOG(VERBOSE) << "signalled EOS";
            }
            ApexCodec_Buffer_setBufferInfo(
                    output,
                    mSignalledOutputEos ? APEXCODEC_FLAG_END_OF_STREAM
                                        : ApexCodec_BufferFlags(0),
                    frameIndex,
                    timestamp);
            *consumed = inSize;
            return APEXCODEC_STATUS_OK;
        }

        // Ignore CSD re-submissions.
        if (flags & C2FrameData::FLAG_CODEC_CONFIG) {
            ApexCodec_Buffer_setBufferInfo(
                    output,
                    mSignalledOutputEos ? APEXCODEC_FLAG_END_OF_STREAM
                                        : ApexCodec_BufferFlags(0),
                    frameIndex,
                    timestamp);
            *consumed = inSize;
            return APEXCODEC_STATUS_OK;
        }

        ApexCodec_LinearBuffer outputBuffer;
        ApexCodec_Buffer_getLinearBuffer(output, &outputBuffer);
        if (outputBuffer.size < kMaxOutputBufferSize) {
            std::vector<uint8_t> configUpdate;
            C2StreamMaxBufferSizeInfo::output outSize(
                    0u /* stream */, kMaxOutputBufferSize);
            AppendParamsToVector(&configUpdate, &outSize);
            output->setOwnedConfigUpdates(std::move(configUpdate));
            return APEXCODEC_STATUS_NO_MEMORY;
        }

        // When seeking to zero, |mCodecDelay| samples has to be discarded
        // instead of |mSeekPreRoll| samples (as we would when seeking to any
        // other timestamp).
        if (timestamp == uint64_t(0)) mSamplesToDiscard = mCodecDelay;

        LOG(VERBOSE) << "data = " << (void*)data << ", inSize = " << inSize
                     << ", outputBuffer.data = " << (void*)outputBuffer.data;
        int numSamples = LFI_CALL(opus_multistream_decode,
                                  mDecoder,
                                  data,
                                  inSize,
                                  reinterpret_cast<int16_t *>(outputBuffer.data),
                                  kMaxOpusOutputPacketSizeSamples,
                                  0);
        if (numSamples < 0) {
            LOG(ERROR) << "opus_multistream_decode returned numSamples " << numSamples;
            numSamples = 0;
            mSignalledError = true;
            return APEXCODEC_STATUS_CORRUPTED;
        }

        *consumed = inSize;
        int outOffset = 0;
        if (mSamplesToDiscard > 0) {
            if (mSamplesToDiscard > numSamples) {
                mSamplesToDiscard -= numSamples;
                numSamples = 0;
            } else {
                numSamples -= mSamplesToDiscard;
                outOffset = mSamplesToDiscard * sizeof(int16_t) * mHeader.channels;
                mSamplesToDiscard = 0;
            }
        }

        if (numSamples) {
            int outSize = numSamples * sizeof(int16_t) * mHeader.channels;
            LOG(VERBOSE) << "out buffer attr. offset " << outOffset << " size " << outSize;

            outputBuffer.data = outputBuffer.data + outOffset;
            *produced = outSize;
            ApexCodec_Buffer_setBufferInfo(output, flags, frameIndex, timestamp);
            ApexCodec_Buffer_setLinearBuffer(output, &outputBuffer);
        } else {
            ApexCodec_Buffer_setBufferInfo(output, flags, frameIndex, timestamp);
            outputBuffer.data = nullptr;
            outputBuffer.size = 0;
            ApexCodec_Buffer_setLinearBuffer(output, &outputBuffer);
            *produced = 0;
        }
        if (eos) {
            mSignalledOutputEos = true;
            LOG(VERBOSE) << "signalled EOS";
        }
        return APEXCODEC_STATUS_OK;
    } else {
        return APEXCODEC_STATUS_OMITTED;
    }
}

}  // namespace android::apexcodecs
