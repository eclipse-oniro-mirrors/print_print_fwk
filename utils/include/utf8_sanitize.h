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
#ifndef PRINT_UTF8_SANITIZE_H
#define PRINT_UTF8_SANITIZE_H

#include <string>

#include <json/json.h>

namespace OHOS {
namespace Print {
/*
 * D5：JSON 序列化出口的 UTF-8 净化。
 * 净化面 = JSON 序列化出口；PPD 原文经 parcel 直传 cups 的打单参数通道不做净化
 * （token 字节保真是行为要求）。
 * 契约：树内字符串无内嵌 NUL（cups 行读截断保证；jsoncpp 转义输出 NUL 为合法序列）。
 */
void Utf8Sanitize(Json::Value &node, const char *where = nullptr);
bool Utf8IsValid(const std::string &str);
}
}
#endif // PRINT_UTF8_SANITIZE_H
