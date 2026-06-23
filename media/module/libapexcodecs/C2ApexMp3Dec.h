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

#ifndef C2_APEX_MP3_DEC_H_
#define C2_APEX_MP3_DEC_H_

#include <SimpleC2Interface.h>
#include <apex/ApexCodecsImpl.h>

#include <memory>

#include "Mp3DecoderSymphonia.h"

namespace android {

class C2ApexMp3Dec : public ::android::apexcodecs::ApexComponentIntf {
public:
    static constexpr char COMPONENT_NAME[] = "c2.android.inproc.mp3.decoder";

private:
    class IntfImpl;

public:
    explicit C2ApexMp3Dec(const std::shared_ptr<IntfImpl> &intfImpl);
    virtual ~C2ApexMp3Dec();

    static std::unique_ptr<::android::apexcodecs::ApexComponentIntf> Create(
            const std::shared_ptr<C2ReflectorHelper> &helper);
    static std::shared_ptr<C2Component::Traits> MakeTraits();
    static void *Map(void *addr, size_t size, int prot, int flags, int fd, off_t offset);
    static int Unmap(void *addr, size_t size);

    // From ApexComponentIntf
    ApexCodec_Status start() override;
    ApexCodec_Status flush() override;
    ApexCodec_Status reset() override;
    std::unique_ptr<::android::apexcodecs::ApexConfigurableIntf> getConfigurable() override;
    ApexCodec_Status process(const ApexCodec_Buffer *input, ApexCodec_Buffer *output,
                             size_t *consumed, size_t *produced) override;

private:
    std::unique_ptr<::android::apexcodecs::ApexConfigurableIntf> mConfigurable;
    std::shared_ptr<IntfImpl> mIntf;
    std::unique_ptr<Mp3DecoderSymphonia> mMp3Decoder;

    bool mSignalledError;
    bool mSignalledOutputEos;
    uint64_t mLastEmittedTimestampUs;
    uint64_t mInputBufferCount;
    uint64_t mProcessedSamples;
    uint64_t mAnchorTimeStamp;
    bool mIsFirst;
    bool mDiscardDelay;
    size_t mSkippedBytes;

    ApexCodec_Status initDecoder();

    C2_DO_NOT_COPY(C2ApexMp3Dec);
};

}  // namespace android

#endif  // C2_APEX_MP3_DEC_H_
