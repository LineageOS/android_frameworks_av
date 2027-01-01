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

#include <android/media/BpAudioFlingerService.h>
#include <gtest/gtest.h>
#include <media/IAudioFlinger.h>

namespace android {
namespace {

class PositionService : public media::IAudioFlingerServiceDelegator {
  public:
    PositionService() : IAudioFlingerServiceDelegator(nullptr) {}

    binder::Status getRenderPosition(int32_t output, media::RenderPosition* position) override {
        if (output != kOutput) return binder::Status::fromStatusT(BAD_VALUE);
        *position = reply;
        return binder::Status::ok();
    }

    static constexpr audio_io_handle_t kOutput = 7;
    media::RenderPosition reply;
};

class RenderPositionTest : public testing::Test {
  protected:
    const sp<PositionService> service = sp<PositionService>::make();
    // Force parcel serialization even though the service lives in this process.
    const sp<AudioFlingerClientAdapter> client = sp<AudioFlingerClientAdapter>::make(
            sp<media::BpAudioFlingerService>::make(IInterface::asBinder(service)));
};

TEST_F(RenderPositionTest, PreservesUnsignedCountersIndependently) {
    constexpr uint32_t positions[] = {0, 1, INT32_MAX, 0x80000000u, 0x80000001u, UINT32_MAX};
    for (uint32_t hal : positions) {
        for (uint32_t dsp : positions) {
            SCOPED_TRACE(testing::Message() << "hal=" << hal << " dsp=" << dsp);
            service->reply.halFrames = static_cast<int32_t>(hal);
            service->reply.dspFrames = static_cast<int32_t>(dsp);
            uint32_t actualHal = 0, actualDsp = 0;
            ASSERT_EQ(OK, client->getRenderPosition(&actualHal, &actualDsp, service->kOutput));
            EXPECT_EQ(hal, actualHal);
            EXPECT_EQ(dsp, actualDsp);
        }
    }
}

TEST_F(RenderPositionTest, OptionalOutputs) {
    service->reply.halFrames = INT32_MIN;
    service->reply.dspFrames = -1;
    uint32_t value = 0;
    ASSERT_EQ(OK, client->getRenderPosition(&value, nullptr, service->kOutput));
    EXPECT_EQ(0x80000000u, value);
    ASSERT_EQ(OK, client->getRenderPosition(nullptr, &value, service->kOutput));
    EXPECT_EQ(UINT32_MAX, value);
}

TEST_F(RenderPositionTest, ErrorLeavesOutputsUntouched) {
    uint32_t hal = 123, dsp = 456;
    EXPECT_NE(OK, client->getRenderPosition(&hal, &dsp, AUDIO_IO_HANDLE_NONE));
    EXPECT_EQ(123u, hal);
    EXPECT_EQ(456u, dsp);
}

}  // namespace
}  // namespace android
