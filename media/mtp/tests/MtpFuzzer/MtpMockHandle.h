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

#ifndef _MTP_MOCK_HANDLE_H
#define _MTP_MOCK_HANDLE_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <vector>
#include <string.h>
#include <algorithm>

#include <utils/Log.h>
#include "IMtpHandle.h"

typedef std::vector<uint8_t> packet_t;

namespace android {

class MtpMockHandle : public IMtpHandle {
private:
    size_t mPacketNumber;
    size_t mPacketOffset;
    std::vector<packet_t> mPackets;

public:
    MtpMockHandle() : mPacketNumber(0), mPacketOffset(0) {}
    ~MtpMockHandle() override {}

    void add_packet(packet_t pkt) { mPackets.push_back(pkt); }

    int read(void* data, size_t len) override {
        ALOGD("MockHandle %s: len=%zu\n", __func__, len);
        if (len == 0 || data == nullptr) return 0;
        if (mPacketNumber >= mPackets.size()) {
            return 0;
        }
        packet_t& pkt = mPackets[mPacketNumber];
        size_t remaining = pkt.size() - mPacketOffset;
        size_t readAmt = std::min(len, remaining);
        if (readAmt > 0) {
            memcpy(data, pkt.data() + mPacketOffset, readAmt);
        }
        mPacketOffset += readAmt;

        if (mPacketOffset >= pkt.size()) {
            mPacketNumber++;
            mPacketOffset = 0;
        }

        return readAmt;
    }

    int write(const void* data, size_t len) override {
        ALOGD("MockHandle %s: len=%zu\n", __func__, len);
        if (len == 0 || data == nullptr) return 0;
        const uint8_t* byteData = reinterpret_cast<const uint8_t*>(data);
        mPackets.emplace_back(byteData, byteData + len);
        return len;
    }

    int receiveFile(mtp_file_range /* mfr */, bool /* zero_packet */) override {
        ALOGD("MockHandle %s\n", __func__);
        return 0; // Success
    }

    int sendFile(mtp_file_range /* mfr */) override {
        ALOGD("MockHandle %s\n", __func__);
        return 0; // Success
    }

    int sendEvent(mtp_event me) override {
        ALOGD("MockHandle %s: len=%zu\n", __func__, me.length);
        return 0; // Success
    }

    int start(bool /* ptp */) override {
        return 0; // Success
    }

    void close() override {}
};

} // namespace android

#endif // _MTP_MOCK_HANDLE_H
