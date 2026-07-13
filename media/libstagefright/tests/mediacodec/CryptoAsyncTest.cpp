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

#include "MediaCodecTestCommon.h"

using namespace android;
using ::testing::_;

TEST(CryptoAsyncTest, CryptoAsyncThreadLeak) {
    static const AString kCodecName{"test.codec"};
    static const AString kCodecOwner{"nobody"};
    static const AString kMediaType{"video/x-test"};

    sp<MockCodec> mockCodec;
    std::function<sp<CodecBase>(const AString &name, const char *owner)> getCodecBase =
        [&mockCodec](const AString &, const char *) {
            mockCodec = new MockCodec([](const std::shared_ptr<MockBufferChannel> &) {});
            ON_CALL(*mockCodec, initiateAllocateComponent(_))
                .WillByDefault([mockCodec](const sp<AMessage> &) {
                    mockCodec->callback()->onComponentAllocated(kCodecName.c_str());
                });
            ON_CALL(*mockCodec, initiateConfigureComponent(_))
                .WillByDefault([mockCodec](const sp<AMessage> &msg) {
                    mockCodec->callback()->onComponentConfigured(msg->dup(), msg->dup());
                });
            ON_CALL(*mockCodec, initiateShutdown(_))
                .WillByDefault([mockCodec](bool) {
                    mockCodec->callback()->onReleaseCompleted();
                });
            return mockCodec;
        };

    sp<ALooper> looper{new ALooper};
    sp<MediaCodec> codec = SetupMediaCodec(
            kCodecOwner, kCodecName, kMediaType, looper, getCodecBase);
    ASSERT_NE(nullptr, codec) << "Codec must not be null";

    // Use nullptr callback target to prevent loopback crash in async mode
    sp<AMessage> cb = new AMessage(0, nullptr);
    codec->setCallback(cb);
    ASSERT_NE(nullptr, mockCodec) << "MockCodec must not be null";

    sp<AMessage> format = new AMessage;
    format->setString("mime", "video/x-test");
    format->setInt32("width", 1920);
    format->setInt32("height", 1080);

    sp<MockICrypto> crypto = new MockICrypto();
    EXPECT_CALL(*crypto, initCheck())
        .WillRepeatedly(testing::Return(OK));
    EXPECT_CALL(*crypto, requiresSecureDecoderComponent(_))
        .WillRepeatedly(testing::Return(false));

    ASSERT_EQ(OK, codec->configure(
            format, nullptr, crypto, MediaCodec::CONFIGURE_FLAG_USE_CRYPTO_ASYNC));

    // Verify looper was created and is running
    sp<ALooper> cryptoLooper = MediaTestHelper::GetCryptoLooper(codec);
    ASSERT_NE(nullptr, cryptoLooper);

    // Release the codec, which should stop the looper
    codec->release();

    // Verify looper is now null (stopped and cleared)
    cryptoLooper = MediaTestHelper::GetCryptoLooper(codec);
    EXPECT_EQ(nullptr, cryptoLooper);

    looper->stop();
}
