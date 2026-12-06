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

#ifndef _MTP_CURSOR_H
#define _MTP_CURSOR_H

#include <stdint.h>
#include <string.h>
#include <android-base/endian.h>
#include <android-base/logging.h>

namespace android {

class MtpCursor {
private:
    const uint8_t* mBuffer;
    uint8_t* mWritableBuffer;
    size_t mSize;
    size_t mOffset;
    bool mHasError;

public:
    MtpCursor(const uint8_t* buffer, size_t size, size_t offset = 0)
        : mBuffer(buffer),
          mWritableBuffer(nullptr),
          mSize(size),
          mOffset(offset),
          mHasError(false) {}

    MtpCursor(uint8_t* buffer, size_t size, size_t offset = 0)
        : mBuffer(buffer),
          mWritableBuffer(buffer),
          mSize(size),
          mOffset(offset),
          mHasError(false) {}

    inline size_t getOffset() const { return mOffset; }
    inline void setOffset(size_t offset) { mOffset = offset; }
    inline size_t remaining() const {
        return (!mHasError && mOffset <= mSize) ? (mSize - mOffset) : 0;
    }
    inline bool ok() const { return !mHasError; }
    inline size_t getSize() const { return mSize; }
    inline uint8_t* getWritableBuffer() const { return mWritableBuffer; }

    inline void clearError() { mHasError = false; }

    inline bool checkBounds(size_t len) {
        if (mHasError || remaining() < len) {
            mHasError = true;
            return false;
        }
        return true;
    }

    template <typename T, typename Converter>
    bool readInteger(T& value, Converter converter) {
        if (!checkBounds(sizeof(T))) return false;
        T temp;
        memcpy(&temp, mBuffer + mOffset, sizeof(T));
        value = converter(temp);
        mOffset += sizeof(T);
        return true;
    }

    template <typename T, typename Converter>
    bool writeInteger(T value, Converter converter) {
        if (!mWritableBuffer || !checkBounds(sizeof(T))) return false;
        T temp = converter(value);
        memcpy(mWritableBuffer + mOffset, &temp, sizeof(T));
        mOffset += sizeof(T);
        return true;
    }

    inline void updateBuffer(const uint8_t* buffer, size_t size) {
        mBuffer = buffer;
        mWritableBuffer = nullptr;
        mSize = size;
        mHasError = false;
    }

    inline void updateBuffer(uint8_t* buffer, size_t size) {
        mBuffer = buffer;
        mWritableBuffer = buffer;
        mSize = size;
        mHasError = false;
    }

    // Reading methods
    bool readUInt8(uint8_t& value) {
        if (!checkBounds(sizeof(value))) return false;
        value = mBuffer[mOffset++];
        return true;
    }

    bool readUInt16(uint16_t& value) {
        return readInteger(value, [](uint16_t x) { return le16toh(x); });
    }

    bool readUInt32(uint32_t& value) {
        return readInteger(value, [](uint32_t x) { return le32toh(x); });
    }

    bool readUInt64(uint64_t& value) {
        return readInteger(value, [](uint64_t x) { return le64toh(x); });
    }

    bool readData(void* dest, size_t length) {
        if (!checkBounds(length)) return false;
        memcpy(dest, mBuffer + mOffset, length);
        mOffset += length;
        return true;
    }

    // Writing methods
    bool writeUInt8(uint8_t value) {
        if (!mWritableBuffer || !checkBounds(sizeof(value))) return false;
        mWritableBuffer[mOffset++] = value;
        return true;
    }

    bool writeUInt16(uint16_t value) {
        return writeInteger(value, [](uint16_t x) { return htole16(x); });
    }

    bool writeUInt32(uint32_t value) {
        return writeInteger(value, [](uint32_t x) { return htole32(x); });
    }

    bool writeUInt64(uint64_t value) {
        return writeInteger(value, [](uint64_t x) { return htole64(x); });
    }

    bool writeData(const void* src, size_t length) {
        if (!mWritableBuffer || !checkBounds(length)) return false;
        memcpy(mWritableBuffer + mOffset, src, length);
        mOffset += length;
        return true;
    }
};

} // namespace android

#endif // _MTP_CURSOR_H
