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

#include <gtest/gtest.h>
#include "MtpCursor.h"

namespace android {

class MtpCursorTest : public ::testing::Test {
protected:
    uint8_t buffer[256];

    void SetUp() override {
        memset(buffer, 0, sizeof(buffer));
    }
};

TEST_F(MtpCursorTest, ReadWriteUInt8) {
    MtpCursor cursor(buffer, sizeof(buffer));
    EXPECT_TRUE(cursor.writeUInt8(0x42));
    EXPECT_EQ(cursor.getOffset(), 1u);

    cursor.setOffset(0);
    uint8_t value;
    EXPECT_TRUE(cursor.readUInt8(value));
    EXPECT_EQ(value, 0x42);
    EXPECT_EQ(cursor.getOffset(), 1u);
}

TEST_F(MtpCursorTest, ReadWriteUInt16) {
    MtpCursor cursor(buffer, sizeof(buffer));
    EXPECT_TRUE(cursor.writeUInt16(0x1234));
    EXPECT_EQ(cursor.getOffset(), 2u);
    // Little-endian check
    EXPECT_EQ(buffer[0], 0x34);
    EXPECT_EQ(buffer[1], 0x12);

    cursor.setOffset(0);
    uint16_t value;
    EXPECT_TRUE(cursor.readUInt16(value));
    EXPECT_EQ(value, 0x1234);
}

TEST_F(MtpCursorTest, ReadWriteUInt32) {
    MtpCursor cursor(buffer, sizeof(buffer));
    EXPECT_TRUE(cursor.writeUInt32(0x12345678));
    EXPECT_EQ(cursor.getOffset(), 4u);
    // Little-endian check
    EXPECT_EQ(buffer[0], 0x78);
    EXPECT_EQ(buffer[1], 0x56);
    EXPECT_EQ(buffer[2], 0x34);
    EXPECT_EQ(buffer[3], 0x12);

    cursor.setOffset(0);
    uint32_t value;
    EXPECT_TRUE(cursor.readUInt32(value));
    EXPECT_EQ(value, 0x12345678u);
}

TEST_F(MtpCursorTest, ReadWriteUInt64) {
    MtpCursor cursor(buffer, sizeof(buffer));
    EXPECT_TRUE(cursor.writeUInt64(0x123456789ABCDEF0ULL));
    EXPECT_EQ(cursor.getOffset(), 8u);

    cursor.setOffset(0);
    uint64_t value;
    EXPECT_TRUE(cursor.readUInt64(value));
    EXPECT_EQ(value, 0x123456789ABCDEF0ULL);
}

TEST_F(MtpCursorTest, ReadWriteData) {
    uint8_t data[] = {0xA, 0xB, 0xC, 0xD};
    MtpCursor cursor(buffer, sizeof(buffer));
    EXPECT_TRUE(cursor.writeData(data, sizeof(data)));

    cursor.setOffset(0);
    uint8_t read_data[4];
    EXPECT_TRUE(cursor.readData(read_data, sizeof(read_data)));
    EXPECT_EQ(memcmp(data, read_data, 4), 0);
}

TEST_F(MtpCursorTest, BoundsRead) {
    MtpCursor cursor(buffer, 2); // Very small buffer
    uint16_t v16;
    uint32_t v32;

    EXPECT_TRUE(cursor.readUInt16(v16));
    EXPECT_FALSE(cursor.readUInt8(buffer[0])); // Should fail
    EXPECT_FALSE(cursor.ok());

    cursor.setOffset(0);
    cursor.clearError();
    EXPECT_FALSE(cursor.readUInt32(v32)); // Should fail
    EXPECT_FALSE(cursor.ok());
}

TEST_F(MtpCursorTest, BoundsWrite) {
    MtpCursor cursor(buffer, 2);
    EXPECT_TRUE(cursor.writeUInt16(0x1234));
    EXPECT_FALSE(cursor.writeUInt8(0x42));
    EXPECT_FALSE(cursor.ok());
}

TEST_F(MtpCursorTest, PoisonState) {
    MtpCursor cursor(buffer, 1);
    uint16_t value;
    EXPECT_FALSE(cursor.readUInt16(value));
    EXPECT_FALSE(cursor.ok());

    // Subsequent operations should also fail even if they would otherwise fit
    uint8_t v8;
    cursor.setOffset(0);
    EXPECT_FALSE(cursor.readUInt8(v8));
}

TEST_F(MtpCursorTest, UpdateBuffer) {
    MtpCursor cursor(buffer, sizeof(buffer));
    cursor.setOffset(10);

    uint8_t new_buffer[512];
    cursor.updateBuffer(new_buffer, sizeof(new_buffer));
    EXPECT_EQ(cursor.getOffset(), 10u);
    EXPECT_EQ(cursor.getSize(), 512u);
    EXPECT_TRUE(cursor.ok());
}

TEST_F(MtpCursorTest, InitialOffset) {
    buffer[10] = 0x42;
    MtpCursor cursor(buffer, sizeof(buffer), 10);
    EXPECT_EQ(cursor.getOffset(), 10u);
    uint8_t value;
    EXPECT_TRUE(cursor.readUInt8(value));
    EXPECT_EQ(value, 0x42);
    EXPECT_EQ(cursor.getOffset(), 11u);
}

TEST_F(MtpCursorTest, ClearError) {
    MtpCursor cursor(buffer, 1);
    uint16_t value;
    EXPECT_FALSE(cursor.readUInt16(value));
    EXPECT_FALSE(cursor.ok());

    cursor.clearError();
    EXPECT_TRUE(cursor.ok());

    // Trigger error again
    EXPECT_FALSE(cursor.readUInt16(value));
    EXPECT_FALSE(cursor.ok());

    // updateBuffer should also clear error
    cursor.updateBuffer(buffer, sizeof(buffer));
    EXPECT_TRUE(cursor.ok());
}

TEST_F(MtpCursorTest, ExploitUnalignedAccess) {
    // This test demonstrates that MtpCursor safely handles unaligned access
    // that would otherwise trigger a SIGBUS on strict-alignment architectures.
    uint8_t unaligned_buffer[8] = {0};
    MtpCursor cursor(unaligned_buffer, sizeof(unaligned_buffer));
    cursor.setOffset(1);
    uint32_t val;
    // The implementation uses memcpy, so this is safe even if &data[1] is not 4-byte aligned.
    EXPECT_TRUE(cursor.readUInt32(val));
}

TEST_F(MtpCursorTest, ExploitOOBRead) {
    // Demonstrate that MtpCursor prevents reading past the logical packet size
    // even if the physical buffer is larger (preventing info leaks).
    uint8_t data[100];
    memset(data, 0xAA, sizeof(data)); // "Sensitive" data

    // Logical packet size is only 10 bytes
    MtpCursor cursor(data, 10);
    cursor.setOffset(10);

    uint32_t val;
    // Attempt to read past the 10th byte.
    // Old implementation (MtpPacket::getUInt32) would have allowed this up to mBufferSize.
    EXPECT_FALSE(cursor.readUInt32(val));
    EXPECT_FALSE(cursor.ok());
}

TEST_F(MtpCursorTest, ExploitUseAfterFreePrevention) {
    // Demonstrate how updateBuffer prevents dangling pointers after reallocation.
    uint8_t* data = (uint8_t*)malloc(10);
    MtpCursor cursor(data, 10);

    // Simulate realloc moving the buffer
    uint8_t* newData = (uint8_t*)malloc(20);
    // In a real exploit, we'd use the old pointer here if not for updateBuffer.
    free(data);

    // Refresh the cursor
    cursor.updateBuffer(newData, 20);

    // Now safe to write to the new location
    EXPECT_TRUE(cursor.writeUInt32(0x12345678u));
    EXPECT_EQ(cursor.getOffset(), 4u);

    free(newData);
}

TEST_F(MtpCursorTest, UnalignedRead) {
    // Manually construct an unaligned 32-bit little-endian value
    uint8_t unaligned_buffer[] = {0, 0x78, 0x56, 0x34, 0x12};
    MtpCursor cursor(unaligned_buffer, sizeof(unaligned_buffer));
    cursor.setOffset(1); // Unaligned offset for uint32_t

    uint32_t value;
    // This would have potentially crashed or read garbage in the old implementation
    // on architectures like ARM with strict alignment requirements.
    EXPECT_TRUE(cursor.readUInt32(value));
    EXPECT_EQ(value, 0x12345678u);
}

TEST_F(MtpCursorTest, UnalignedWrite) {
    MtpCursor cursor(buffer, sizeof(buffer));
    cursor.setOffset(1); // Unaligned offset for uint32_t

    uint32_t value = 0x87654321u;
    EXPECT_TRUE(cursor.writeUInt32(value));

    // Verify it was written correctly in little-endian at the unaligned offset
    EXPECT_EQ(buffer[1], 0x21);
    EXPECT_EQ(buffer[2], 0x43);
    EXPECT_EQ(buffer[3], 0x65);
    EXPECT_EQ(buffer[4], 0x87);
}

} // namespace android
