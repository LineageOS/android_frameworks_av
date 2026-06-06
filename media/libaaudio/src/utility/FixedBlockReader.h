/*
 * Copyright (C) 2017 The Android Open Source Project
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

#ifndef AAUDIO_FIXED_BLOCK_READER_H
#define AAUDIO_FIXED_BLOCK_READER_H

#include <stdint.h>

#include "FixedBlockAdapter.h"

/**
 * Read from a fixed-size block to a variable sized block.
 *
 * This can be used to convert a pull data flow from fixed sized buffers to variable sized buffers.
 * An example would be an audio output callback that reads from the app.
 */
class FixedBlockReader : public FixedBlockAdapter
{
public:
    explicit FixedBlockReader(FixedBlockProcessor &fixedBlockProcessor);

    virtual ~FixedBlockReader() = default;

    int32_t open(int32_t bytesPerFixedBlock) override;

    int32_t readFromStorage(uint8_t *buffer, int32_t numBytes);

    int32_t getBytesInStorage() const {
        return (mAvailable > mPosition) ? (mAvailable - mPosition) : 0;
    }

    /**
     * Discard the specified number of bytes from the internal storage
     * that would be considered the most recent written data (and thus
     * the final data to be read from the storage).
     *
     * @param bytes number of bytes to discard.
     */
    void flushLastBytesInStorage(int32_t bytes) {
        if (bytes <= 0) return;
        const int32_t bytesInStorage = getBytesInStorage();
        if (bytes > bytesInStorage) {
            bytes = bytesInStorage;
        }
        mAvailable -= bytes;
    }

    /**
     * Read into a variable sized block.
     */
    AdapterProcessResult processVariableBlock(uint8_t *buffer, int32_t numBytes) override;

    void flush();
};


#endif /* AAUDIO_FIXED_BLOCK_READER_H */
