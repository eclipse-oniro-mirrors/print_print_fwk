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
/*
 * Phone-form variant of the UTF-8 sanitizer, forked from
 * utils/src/utf8_sanitize.cpp (branch issue-utf8-sanitize-string-range).
 * The two copies evolve independently on purpose: a change to the shared
 * utils implementation does not take effect for the phone service build,
 * and sanitizer behavior differences between the two forms must be ported
 * explicitly after review. The public contract stays in the shared header
 * utils/include/utf8_sanitize.h.
 */

#include "utf8_sanitize.h"

#include <cstring>

#include "print_log.h"

namespace OHOS {
namespace Print {
namespace {
/* 边界值为行业固定定义（The Unicode Standard / RFC 3629），非项目自定义魔数 */
constexpr size_t UTF8_SEQ_TWO = 2;
constexpr size_t UTF8_SEQ_THREE = 3;
constexpr size_t UTF8_SEQ_FOUR = 4;
constexpr size_t UTF8_CONT_BITS = 6;
constexpr size_t UTF8_LEAD_DATA_BITS = 7;
constexpr unsigned int UTF8_CP_MIN_TWO = 0x80u;
constexpr unsigned int UTF8_CP_MIN_THREE = 0x800u;
constexpr unsigned int UTF8_CP_MIN_FOUR = 0x10000u;
constexpr unsigned int UTF16_SURROGATE_FIRST = 0xD800u;
constexpr unsigned int UTF16_SURROGATE_LAST = 0xDFFFu;
constexpr unsigned int UTF8_CP_MAX = 0x10FFFFu;

struct FixStat {
    uint32_t valueFixes = 0;
    uint32_t keyDrops = 0;
};

size_t Utf8LeadNeed(unsigned char lead)
{
    if (lead < 0x80) {
        return 1;
    }
    if ((lead & 0xE0) == 0xC0) {
        return UTF8_SEQ_TWO;
    }
    if ((lead & 0xF0) == 0xE0) {
        return UTF8_SEQ_THREE;
    }
    if ((lead & 0xF8) == 0xF0) {
        return UTF8_SEQ_FOUR;
    }
    return 0;
}

/*
 * 返回 [pos, len) 处完整合法 UTF-8 序列长度（含首字节）；对非法首字节、
 * 截断的后继字节、缓冲尾悬空前缀、过长编码、代理码点（RFC 3629 禁止出现在
 * UTF-8 中）、超码点上限一律返回 0。指针+长度形参，无中间拷贝。
 */
size_t Utf8SeqLen(const char *data, size_t len, size_t pos)
{
    const unsigned char lead = static_cast<unsigned char>(data[pos]);
    const size_t need = Utf8LeadNeed(lead);
    if (need == 0 || need > len - pos) {
        return 0;
    }
    unsigned int cp = lead & ((1u << (UTF8_LEAD_DATA_BITS - need)) - 1u);
    for (size_t i = 1; i < need; i++) {
        const unsigned char byte = static_cast<unsigned char>(data[pos + i]);
        if ((byte & 0xC0) != 0x80) {
            return 0;
        }
        cp = (cp << UTF8_CONT_BITS) | (byte & 0x3F);
    }
    if ((need == UTF8_SEQ_TWO && cp < UTF8_CP_MIN_TWO) ||
        (need == UTF8_SEQ_THREE && cp < UTF8_CP_MIN_THREE) ||
        (need == UTF8_SEQ_FOUR && cp < UTF8_CP_MIN_FOUR)) {
        return 0;
    }
    if (cp >= UTF16_SURROGATE_FIRST && cp <= UTF16_SURROGATE_LAST) {
        return 0;
    }
    return cp <= UTF8_CP_MAX ? need : 0;
}

bool Utf8BufClean(const char *data, size_t len)
{
    size_t pos = 0;
    while (pos < len) {
        const size_t n = Utf8SeqLen(data, len, pos);
        if (n == 0) {
            return false;
        }
        pos += n;
    }
    return true;
}

/* 非法位置逐字节删除后继续扫描，保留全部合法序列；仅在确认有非法字节后调用 */
std::string Utf8StripIllegal(const char *data, size_t len)
{
    std::string out;
    out.reserve(len);
    size_t pos = 0;
    while (pos < len) {
        const size_t n = Utf8SeqLen(data, len, pos);
        if (n == 0) {
            pos++;
            continue;
        }
        out.append(data + pos, n);
        pos += n;
    }
    return out;
}

bool Utf8TreeHasIllegal(const Json::Value &node)
{
    if (node.isString()) {
        /* 值路径用 getString(&begin,&end) 取真实字节区间（jsoncpp 1.9.6
           json_value.cpp:616）：嵌入 NUL 不截断、空缓冲显式失败、零拷贝；
           asCString+strlen 在含 NUL 值上会漏检尾部。
           对象键路径用 memberName() 取 map 自有缓冲（it.key() 按值返回临时对象，
           对其 asCString 是悬垂指针，禁用） */
        char const *vbegin = nullptr;
        char const *vend = nullptr;
        if (!node.getString(&vbegin, &vend)) {
            return false;
        }
        return !Utf8BufClean(vbegin, static_cast<size_t>(vend - vbegin));
    }
    if (node.isArray()) {
        for (const auto &item : node) {
            if (Utf8TreeHasIllegal(item)) {
                return true;
            }
        }
        return false;
    }
    if (node.isObject()) {
        for (Json::Value::const_iterator it = node.begin(); it != node.end(); ++it) {
            char const *keyEnd = nullptr;
            const char *key = it.memberName(&keyEnd);  /* map-owned [key, keyEnd), embedded-NUL safe */
            if (!Utf8BufClean(key, static_cast<size_t>(keyEnd - key)) || Utf8TreeHasIllegal(*it)) {
                return true;
            }
        }
    }
    return false;
}

Json::Value SanitizeNode(const Json::Value &node, FixStat &stat)
{
    if (node.isString()) {
        char const *vbegin = nullptr;
        char const *vend = nullptr;
        if (!node.getString(&vbegin, &vend)) {
            return Json::Value(std::string(""));
        }
        const size_t rawLen = static_cast<size_t>(vend - vbegin);
        std::string cleaned = Utf8StripIllegal(vbegin, rawLen);
        if (cleaned.size() != rawLen) {
            stat.valueFixes++;
        }
        return Json::Value(cleaned);
    }
    if (node.isArray()) {
        Json::Value arr(Json::arrayValue);
        for (const auto &item : node) {
            arr.append(SanitizeNode(item, stat));
        }
        return arr;
    }
    if (node.isObject()) {
        Json::Value obj(Json::objectValue);
        for (Json::Value::const_iterator it = node.begin(); it != node.end(); ++it) {
            char const *keyEnd = nullptr;
            const char *key = it.memberName(&keyEnd);  /* map-owned [key, keyEnd), embedded-NUL safe */
            if (!Utf8BufClean(key, static_cast<size_t>(keyEnd - key))) {
                stat.keyDrops++;
                continue;
            }
            obj[std::string(key, keyEnd)] = SanitizeNode(*it, stat);
        }
        return obj;
    }
    return node;
}
} // namespace

void Utf8Sanitize(Json::Value &node, const char *where)
{
    if (!Utf8TreeHasIllegal(node)) {
        return;
    }
    FixStat stat;
    node = SanitizeNode(node, stat);
    PRINT_HILOGW("utf8 sanitized at exit %{public}s, value-fixes=%{public}u, key-drops=%{public}u",
        (where != nullptr) ? where : "unspecified", stat.valueFixes, stat.keyDrops);
}

bool Utf8IsValid(const std::string &str)
{
    return Utf8BufClean(str.data(), str.size());
}
}
}
