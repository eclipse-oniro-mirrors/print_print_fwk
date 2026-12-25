/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#ifndef PRINT_CUSTOM_PAGE_SIZE_CONSTANTS_H
#define PRINT_CUSTOM_PAGE_SIZE_CONSTANTS_H

#include <cstdint>
#include <string>

namespace OHOS::Print {
inline const std::string CUSTOM_PAGE_SIZE_RANGE_KEY = "customPageSizeRange";
inline const std::string CUSTOM_PAGE_SIZE_LIST_KEY = "customPageSizeList";
inline const std::string DEFAULT_CUSTOM_PAGE_SIZE_ID_KEY = "defaultCustomPageSizeId";
inline const std::string CUSTOM_PAGE_SIZE_ID_PREFIX = "custom:";
inline const std::string CUSTOM_PAGE_SIZE_MIN_WIDTH = "minWidth";
inline const std::string CUSTOM_PAGE_SIZE_MAX_WIDTH = "maxWidth";
inline const std::string CUSTOM_PAGE_SIZE_MIN_HEIGHT = "minHeight";
inline const std::string CUSTOM_PAGE_SIZE_MAX_HEIGHT = "maxHeight";
inline const std::string CUSTOM_PAGE_SIZE_ITEM_ID = "id";
inline const std::string CUSTOM_PAGE_SIZE_ITEM_NAME = "name";
inline const std::string CUSTOM_PAGE_SIZE_ITEM_WIDTH = "width";
inline const std::string CUSTOM_PAGE_SIZE_ITEM_HEIGHT = "height";
constexpr uint32_t MAX_CUSTOM_PAGE_SIZE_COUNT = 20;
constexpr uint32_t MAX_CUSTOM_PAGE_SIZE_NAME_LENGTH = 64;
}  // namespace OHOS::Print
#endif  // PRINT_CUSTOM_PAGE_SIZE_CONSTANTS_H
