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

#ifndef ANDROID_C2_APEX_FLAC_DEC_H_
#define ANDROID_C2_APEX_FLAC_DEC_H_

#include <SimpleC2Interface.h>
#include <apex/ApexCodecsImpl.h>

#include <memory>
#include <queue>
#include <vector>

#include "FLACDecoderSymphonia.h"

namespace android {

class C2ApexFlacDec : public ::android::apexcodecs::ApexComponentIntf {
public:
    static constexpr char COMPONENT_NAME[] = "c2.android.inproc.flac.decoder";

private:
    class IntfImpl;

public:
    explicit C2ApexFlacDec(const std::shared_ptr<IntfImpl> &intfImpl);
    virtual ~C2ApexFlacDec();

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
    ApexCodec_Status initDecoder();

    std::unique_ptr<::android::apexcodecs::ApexConfigurableImpl> mConfigurable;
    std::shared_ptr<IntfImpl> mIntf;

    std::unique_ptr<FLACDecoderSymphonia> mFLACDecoder;
    SymphoniaStreamInfo mStreamInfo;
    bool mSignalledError;
    bool mSignalledOutputEos;
    bool mHasStreamInfo;
    size_t mInputBufferCount;

    uint64_t mCurrentTimestampUs;
    uint64_t mCurrentFrameIndex;
    uint64_t mLastEmittedTimestampUs;

    std::queue<std::pair<uint64_t, uint64_t>> mPendingTimestamps;

    C2_DO_NOT_COPY(C2ApexFlacDec);
};

}  // namespace android

#endif  // ANDROID_C2_APEX_FLAC_DEC_H_
