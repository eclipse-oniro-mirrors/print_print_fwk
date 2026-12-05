/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "print_cups_ppd.h"
#include "print_service_converter.h"
#include "print_log.h"
#include <algorithm>
#include <map>
#include <vector>
#include <sstream>
#include <cctype>
#include <cstring>
#include "utf8_sanitize.h"

namespace OHOS::Print {
using namespace std;

static const char *CUPS_LANGUAGES_KEYWORD = "cupsLanguages";
constexpr size_t SUPPORTED_LANGUAGES_MAX_VALUE_LEN = 4096;
constexpr unsigned int SUPPORTED_LANGUAGES_MAX_COUNT = 64;
constexpr size_t PPD_LANGUAGE_MAX_INPUT_LEN = 32;
constexpr size_t PPD_LANGUAGE_SEG_LEN = 2;
constexpr size_t PPD_LANGUAGE_SCRIPT_LEN = 4;    // script segment (Hans, Hant, Latn...)
constexpr size_t PPD_LANGUAGE_FULL_TAG_LEN = 5;   // ll_CC form, e.g. zh_CN
constexpr size_t PPD_LANGUAGE_SEG_BUF_SIZE = 8;  // segment char buffer (max segment + NUL)

const std::vector<std::string> baseOptionStr = {
    "PageSize",
    "PageRegion",
    "MediaType",
    "ColorModel",
    "OutputMode",
    "cupsPrintQuality",
    "Duplex",
    "JCLDuplex",
    "EFDuplex",
    "EFDuplexing",
    "KD03Duplex",
    "Collate",
    "OutputOrder",
    "CNGrayscale",
    "BRMonoColor",
    "orientation-requested"
};

using StdStringMultiMap = std::multimap<const std::string, const std::string>;
static const StdStringMultiMap MMAP_CUPS_CHOICE_PAGE_SIZE = {
    {PAGE_SIZE_ID_ISO_A0, "A0"},
    {PAGE_SIZE_ID_ISO_A1, "A1"},
    {PAGE_SIZE_ID_ISO_A2, "A2"},
    {PAGE_SIZE_ID_ISO_A3, "A3"},
    {PAGE_SIZE_ID_ISO_A4, "A4"},
    {PAGE_SIZE_ID_ISO_A5, "A5"},
    {PAGE_SIZE_ID_ISO_A6, "A6"},
    {PAGE_SIZE_ID_ISO_A7, "A7"},
    {PAGE_SIZE_ID_ISO_A8, "A8"},
    {PAGE_SIZE_ID_ISO_A9, "A9"},
    {PAGE_SIZE_ID_ISO_A10, "A10"},
    {PAGE_SIZE_ID_ISO_B0, "ISOB0"},
    {PAGE_SIZE_ID_ISO_B1, "ISOB1"},
    {PAGE_SIZE_ID_ISO_B2, "ISOB2"},
    {PAGE_SIZE_ID_ISO_B3, "ISOB3"},
    {PAGE_SIZE_ID_ISO_B4, "ISOB4"},
    {PAGE_SIZE_ID_ISO_B5, "ISOB5"},
    {PAGE_SIZE_ID_ISO_B6, "ISOB6"},
    {PAGE_SIZE_ID_ISO_B7, "ISOB7"},
    {PAGE_SIZE_ID_ISO_B8, "ISOB8"},
    {PAGE_SIZE_ID_ISO_B9, "ISOB9"},
    {PAGE_SIZE_ID_ISO_B10, "ISOB10"},
    {PAGE_SIZE_ID_ISO_C0, "EnvC0"},
    {PAGE_SIZE_ID_ISO_C1, "EnvC1"},
    {PAGE_SIZE_ID_ISO_C2, "EnvC2"},
    {PAGE_SIZE_ID_ISO_C3, "EnvC3"},
    {PAGE_SIZE_ID_ISO_C4, "EnvC4"},
    {PAGE_SIZE_ID_ISO_C5, "EnvC5"},
    {PAGE_SIZE_ID_ISO_C6, "EnvC6"},
    {PAGE_SIZE_ID_ISO_C6, "Yougata2"},
    {PAGE_SIZE_ID_ISO_C7, "Env7"},
    {PAGE_SIZE_ID_ISO_C8, "Env8"},
    {PAGE_SIZE_ID_ISO_C9, "EnvC9"},
    {PAGE_SIZE_ID_ISO_C10, "EnvC10"},
    {PAGE_SIZE_ID_ISO_DL, "EnvDL"},
    {PAGE_SIZE_ID_ISO_DL, "envelopdlp"},
    {PAGE_SIZE_ID_JIS_B0, "B0"},
    {PAGE_SIZE_ID_JIS_B1, "B1"},
    {PAGE_SIZE_ID_JIS_B2, "B2"},
    {PAGE_SIZE_ID_JIS_B3, "B3"},
    {PAGE_SIZE_ID_JIS_B4, "B4"},
    {PAGE_SIZE_ID_JIS_B5, "B5"},
    {PAGE_SIZE_ID_JIS_B5, "JISB5"},
    {PAGE_SIZE_ID_JIS_B6, "B6"},
    {PAGE_SIZE_ID_JIS_B7, "B7"},
    {PAGE_SIZE_ID_JIS_B8, "B8"},
    {PAGE_SIZE_ID_JIS_B9, "B9"},
    {PAGE_SIZE_ID_JIS_B10, "B10"},
    {PAGE_SIZE_ID_JIS_EXEC, "216x330mm"},
    {PAGE_SIZE_ID_JPN_CHOU2, "EnvChou2"},
    {PAGE_SIZE_ID_JPN_CHOU3, "EnvChou3"},
    {PAGE_SIZE_ID_JPN_CHOU3, "Younaga3"},
    {PAGE_SIZE_ID_JPN_CHOU3, "Nagagata3"},
    {PAGE_SIZE_ID_JPN_CHOU4, "EnvChou40"},
    {PAGE_SIZE_ID_JPN_HAGAKI, "Postcard"},
    {PAGE_SIZE_ID_NA_FOOLSCAP, "Folio"},
    {PAGE_SIZE_ID_NA_FOOLSCAP, "foolscap"},
    {PAGE_SIZE_ID_NA_LEGAL, "Legal"},
    {PAGE_SIZE_ID_NA_LETTER, "Letter"},
    {PAGE_SIZE_ID_NA_EXECUTIVE, "Executive"},
    {PAGE_SIZE_ID_PRC1, "EnvPRC1"},
    {PAGE_SIZE_ID_PRC2, "EnvPRC2"},
    {PAGE_SIZE_ID_PRC4, "EnvPRC4"},
    {PAGE_SIZE_ID_PRC6, "EnvPRC6"},
    {PAGE_SIZE_ID_PRC7, "EnvPRC7"},
    {PAGE_SIZE_ID_PRC8, "EnvPRC8"},
    {PAGE_SIZE_ID_PRC16, "PRC16K"},
    {PAGE_SIZE_ID_PRC_16K, "16K"},
    {PAGE_SIZE_ID_PRC_16K, "184x260mm"},
    {PAGE_SIZE_ID_ROC_16K, "roc16k"},
    {PAGE_SIZE_ID_ROC_16K, "K16A"},
    {PAGE_SIZE_ID_ROC_16K, "197x273mm"},
    {PAGE_SIZE_ID_ROC_8K, "roc8k"},
    {PAGE_SIZE_ID_NA_INDEX_4X6, "4x6"},
    {PAGE_SIZE_ID_NA_INDEX_5X7, "5x7in"},
    {PAGE_SIZE_ID_NA_GOVT_LETTER, "8x10"},
    {PAGE_SIZE_ID_OE_PHOTO_L, "l"},
};

static const StdStringMultiMap MMAP_CUPS_CHOICE_QUALITY = {
    {CUPS_PRINT_QUALITY_DRAFT, "Draft"},
    {CUPS_PRINT_QUALITY_DRAFT, "Fast"},
    {CUPS_PRINT_QUALITY_NORMAL, "Normal"},
    {CUPS_PRINT_QUALITY_HIGH, "High"},
    {CUPS_PRINT_QUALITY_HIGH, "Best"},
};

static const StdStringMultiMap MMAP_CUPS_CHOICE_COLOR_MODEL = {
    {CUPS_PRINT_COLOR_MODE_MONOCHROME, "Gray"},
    {CUPS_PRINT_COLOR_MODE_MONOCHROME, "monochrome"},
    {CUPS_PRINT_COLOR_MODE_COLOR, "RGB"},
    {CUPS_PRINT_COLOR_MODE_COLOR, "CMYK"},
    {CUPS_PRINT_COLOR_MODE_COLOR, "color"},
};

static const StdStringMultiMap MMAP_CUPS_CHOICE_DUPLEX = {
    {CUPS_SIDES_ONE_SIDED, "None"},
    {CUPS_SIDES_TWO_SIDED_PORTRAIT, "DuplexNoTumble"},
    {CUPS_SIDES_TWO_SIDED_LANDSCAPE, "DuplexTumble"},
};

static const StdStringMultiMap MMAP_CUPS_CHOICE_MEDIA_TYPE = {
    {CUPS_MEDIA_TYPE_ENVELOPE, "Envelope"},
    {CUPS_MEDIA_TYPE_LABELS, "Label"},
    {CUPS_MEDIA_TYPE_LABELS, "Labels"},
    {CUPS_MEDIA_TYPE_LETTERHEAD, "Letterhead"},
    {CUPS_MEDIA_TYPE_PHOTO, "photographic"},
    {CUPS_MEDIA_TYPE_PHOTO_GLOSSY, "Glossy"},
    {CUPS_MEDIA_TYPE_PHOTO_MATTE, "Matte"},
    {CUPS_MEDIA_TYPE_PLAIN, "Plain"},
    {CUPS_MEDIA_TYPE_PLAIN, "Stationery"},
    {CUPS_MEDIA_TYPE_TRANSPARENCY, "Transparency"},
    {"stationery-recycled", "Recycled"},
    {"stationery-inkjet", "Inkjet"},
    {"photographic-high-gloss", "HighGloss"},
};

static const StdStringMultiMap MMAP_CUPS_CHOICE_COLLATE = {
    {PRINT_PARAM_VAL_TRUE, "True"},
    {PRINT_PARAM_VAL_FALSE, "False"},
};

static const std::string PPD_OPT_NAME_PAGESIZE = "PageSize";
static const std::string PPT_OPT_NAME_MEDIA_TYPE = "MediaType";
static const std::string PPD_OPT_NAME_PRINTQUALITY = "cupsPrintQuality";
static const std::string PPD_OPT_NAME_QUALITY = "Quality";
static const std::string PPD_OPT_NAME_QUALITY_OUTPUT_MODE = "OutputMode";
static const std::string PPD_OPT_NAME_COLOR_MODE = "ColorModel";
static const std::string PPD_OPT_NAME_DUPLEX = "Duplex";
static const std::string PPT_OPT_NAME_JCLDUPLEX = "JCLDuplex";
static const std::string PPD_OPT_NAME_EFDUPLEX = "EFDuplex";
static const std::string PPD_OPT_NAME_EFDUPLEXING = "EFDuplexing";
static const std::string PPT_OPT_NAME_KD03DUPLEX = "KD03Duplex";
static const std::string PPT_OPT_NAME_COLLATE = "Collate";

struct CupsOptionInfo {
    // Avoid redundant copy, must point to static variables.
    const std::string &name;
    const StdStringMultiMap &choiceMmap;
};

static const std::multimap<const std::string, const CupsOptionInfo> CUPS_PPD_FIELD_MMAP = {
    {PRINT_PARAM_TYPE_PAGE_SIZE, {PPD_OPT_NAME_PAGESIZE, MMAP_CUPS_CHOICE_PAGE_SIZE}},
    {PRINT_PARAM_TYPE_MEDIA_TYPE, {PPT_OPT_NAME_MEDIA_TYPE, MMAP_CUPS_CHOICE_MEDIA_TYPE}},
    {PRINT_PARAM_TYPE_QUALITY, {PPD_OPT_NAME_PRINTQUALITY, MMAP_CUPS_CHOICE_QUALITY}},
    {PRINT_PARAM_TYPE_QUALITY, {PPD_OPT_NAME_QUALITY, MMAP_CUPS_CHOICE_QUALITY}},
    {PRINT_PARAM_TYPE_QUALITY, {PPD_OPT_NAME_QUALITY_OUTPUT_MODE, MMAP_CUPS_CHOICE_QUALITY}},
    {PRINT_PARAM_TYPE_COLOR_MODE, {PPD_OPT_NAME_COLOR_MODE, MMAP_CUPS_CHOICE_COLOR_MODEL}},
    {PRINT_PARAM_TYPE_DUPLEX_MODE, {PPD_OPT_NAME_DUPLEX, MMAP_CUPS_CHOICE_DUPLEX}},
    {PRINT_PARAM_TYPE_DUPLEX_MODE, {PPT_OPT_NAME_JCLDUPLEX, MMAP_CUPS_CHOICE_DUPLEX}},
    {PRINT_PARAM_TYPE_DUPLEX_MODE, {PPD_OPT_NAME_EFDUPLEX, MMAP_CUPS_CHOICE_DUPLEX}},
    {PRINT_PARAM_TYPE_DUPLEX_MODE, {PPD_OPT_NAME_EFDUPLEXING, MMAP_CUPS_CHOICE_DUPLEX}},
    {PRINT_PARAM_TYPE_DUPLEX_MODE, {PPT_OPT_NAME_KD03DUPLEX, MMAP_CUPS_CHOICE_DUPLEX}},
    {PRINT_PARAM_TYPE_DELIVERY_ORDER, {PPT_OPT_NAME_COLLATE, MMAP_CUPS_CHOICE_COLLATE}},
};

static const std::map<const std::string, const std::string> MAP_CUPS_OPTNAME_TO_TYPE = {
    {PPD_OPT_NAME_PAGESIZE, PRINT_PARAM_TYPE_PAGE_SIZE},
    {PPT_OPT_NAME_MEDIA_TYPE, PRINT_PARAM_TYPE_MEDIA_TYPE},
    {PPD_OPT_NAME_PRINTQUALITY, PRINT_PARAM_TYPE_QUALITY},
    {PPD_OPT_NAME_QUALITY, PRINT_PARAM_TYPE_QUALITY},
    {PPD_OPT_NAME_QUALITY_OUTPUT_MODE, PRINT_PARAM_TYPE_QUALITY},
    {PPD_OPT_NAME_COLOR_MODE, PRINT_PARAM_TYPE_COLOR_MODE},
    {PPD_OPT_NAME_DUPLEX, PRINT_PARAM_TYPE_DUPLEX_MODE},
    {PPT_OPT_NAME_JCLDUPLEX, PRINT_PARAM_TYPE_DUPLEX_MODE},
    {PPD_OPT_NAME_EFDUPLEX, PRINT_PARAM_TYPE_DUPLEX_MODE},
    {PPD_OPT_NAME_EFDUPLEXING, PRINT_PARAM_TYPE_DUPLEX_MODE},
    {PPT_OPT_NAME_KD03DUPLEX, PRINT_PARAM_TYPE_DUPLEX_MODE},
    {PPT_OPT_NAME_COLLATE, PRINT_PARAM_TYPE_DELIVERY_ORDER},
};

// Immutable query context: PPD handle + target language, created once per query.
struct PpdLocale {
    ppd_file_t *ppd;
    std::string language;   // caller's tag verbatim: response "language" field + layer keys
    std::string llCC;       // resolved attribute prefix: _ppdLocalizedAttr lookups only
};

static const char *GetLocalizedText(const PpdLocale &ctx, const char *keyword,
    const char *spec, bool &hasTranslation)
{
    ppd_attr_t *locattr = _ppdLocalizedAttr(ctx.ppd, keyword, spec, ctx.llCC.c_str());
    if (locattr == nullptr || locattr->text[0] == '\0') {
        hasTranslation = false;
        return "";
    }
    hasTranslation = true;
    return locattr->text;
}

// Capability zh-layer lookup (D6, 2026-11-27 ruling): a miss (localized attribute absent
// OR inline text empty) yields "" so the app can tell "no inline translation for this
// token" from a real one, and fall back to built-in strings (standard dimensions) or
// the default layer (non-standard). Pre-D6 the absent case returned the caller's
// default text, indistinguishable from a translation; empty-text-as-is legacy nuance
// converges into the same "" placeholder.
const char *GetCNFromPpdAttr(ppd_file_t *ppd, const char *keyword, const char* choice)
{
    ppd_attr_t *locattrCN = _ppdLocalizedAttr(ppd, keyword, choice, "zh_CN");
    if (locattrCN == nullptr || locattrCN->text[0] == '\0') {
        return "";
    }

    return locattrCN->text;
}

void GetAdvanceOptJsSingleJSFromOption(ppd_file_t *ppd, ppd_option_t *opt, Json::Value& advanceOptJsSingle)
{
    Json::Value advanceChoiceJs;
    Json::Value advanceChoiceJsDefaultLanguage;
    Json::Value advanceChoiceJsCNLanguage;
    Json::Value advanceOptionTextJs;

    PRINT_HILOGI("option=%{public}s default=%{public}s text=%{public}s\n", opt->keyword, opt->defchoice, opt->text);
    ppd_choice_t* choices = opt->choices;
    PRINT_CHECK_NULL_RETURN_VOID(choices);
    for (int k = 0; k < opt->num_choices; k++) {
        if (choices + k == nullptr) {
            PRINT_HILOGE("PPD choice found error: %{public}s", opt->keyword);
            break;
        }
        if (!strcmp(choices[k].choice, "Custom") && ppdFindCustomOption(ppd, opt->keyword)) {
            PRINT_HILOGI("Ignore Custom PPD Choice: %{public}s", opt->keyword);
            continue;
        }
        advanceChoiceJsDefaultLanguage[choices[k].choice] = choices[k].text;
        advanceChoiceJsCNLanguage[choices[k].choice] = GetCNFromPpdAttr(ppd, opt->keyword, choices[k].choice);
    }
    advanceChoiceJs["default"] = advanceChoiceJsDefaultLanguage;
    advanceChoiceJs["zh_CN"] = advanceChoiceJsCNLanguage;
    advanceOptionTextJs["default"] = opt->text;
    advanceOptionTextJs["zh_CN"] = GetCNFromPpdAttr(ppd, "Translation", opt->keyword);
    advanceOptJsSingle["choice"] = advanceChoiceJs;
    advanceOptJsSingle["keyword"] = opt->keyword;
    advanceOptJsSingle["optionText"] = advanceOptionTextJs;
    advanceOptJsSingle["uiType"] = opt->ui;
}

void GetAdvanceOptionsFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    cups_array_t *options_arr = ppd->options;
    Json::Value advanceOptJs;
    Json::Value advanceDefaultJs;
    for (ppd_option_t *opt = (ppd_option_t*)cupsArrayFirst(options_arr);
        opt != nullptr; opt = (ppd_option_t*)cupsArrayNext(options_arr)) {
        if (advanceOptJs.size() > ADVANCE_OPTION_MAXLENGTH) {
            PRINT_HILOGE("AdvanceOption size is over max length!");
            break;
        }
        if (std::find(baseOptionStr.begin(), baseOptionStr.end(), string(opt->keyword)) != baseOptionStr.end()) {
            continue;
        }
        if (opt->ui == PPD_UI_PICKMANY) {
            PRINT_HILOGW("PPD_UI_PICKMANY Found: %{public}s", opt->keyword);
            continue;
        }
        advanceDefaultJs[opt->keyword] = opt->defchoice;
        Json::Value advanceOptJsSingle;
        GetAdvanceOptJsSingleJSFromOption(ppd, opt, advanceOptJsSingle);
        advanceOptJs.append(advanceOptJsSingle);
    }
    // D5: PPD-sourced text may carry cups 80-byte truncated UTF-8 tails; sanitize at
    // each serialization exit before writing (values only; shape untouched).
    Utf8Sanitize(advanceOptJs, "advanceOptions");
    printerCaps.SetPrinterAttrNameAndValue("advanceOptions", PrintJsonUtil::WriteString(advanceOptJs).c_str());
    Utf8Sanitize(advanceDefaultJs, "advanceDefault");
    printerCaps.SetPrinterAttrNameAndValue("advanceDefault", PrintJsonUtil::WriteString(advanceDefaultJs).c_str());
}

void FindDefaultPageSize(_ppd_cache_t *ppdCache, ppd_option_t *sizeOption, PrinterCapability &printerCaps)
{
    // find default media size
    if (sizeOption && sizeOption->defchoice) {
        pwg_size_t *pwgSize = _ppdCacheGetSize(ppdCache, sizeOption->defchoice, nullptr);
        if (pwgSize == nullptr) {
            PRINT_HILOGE("Failed to get default page size, pwgSize is nullptr.");
            return;
        }
        PRINT_HILOGI("Default page size: %{public}s, defchoice : %{public}s", pwgSize->map.ppd, sizeOption->defchoice);
        std::string defaultPageSizeId;
        if (!ConvertPageSizeId(pwgSize->map.pwg, defaultPageSizeId)) {
            defaultPageSizeId = std::string(pwgSize->map.ppd);
        }
        printerCaps.SetPrinterAttrNameAndValue("defaultPageSizeId", defaultPageSizeId.c_str());
    } else {
        PRINT_HILOGE("Default page size: None");
    }
}

void ParsePageSizeAttributesFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    Json::Value mediaSizeMap;
    Json::Value mediaSizeMapDefaultLanguage;
    Json::Value mediaSizeMapCNLanguage;
    _ppd_cache_t *ppdCache = ppd->cache;
    pwg_size_t *cacheSizes = ppdCache->sizes;
    if (cacheSizes == nullptr) {
        PRINT_HILOGE("cacheSizes get nullptr!");
        return;
    }
    std::vector<PrintPageSize> supportedPageSizes;
    ppd_option_t *sizeOption = ppdFindOption(ppd, "PageSize");

    for (int i = 0; i < ppdCache->num_sizes; i++) {
        pwg_size_t pwgSize = cacheSizes[i];
        ppd_choice_t *sizeChoice = ppdFindChoice(sizeOption, pwgSize.map.ppd);
        if (sizeChoice == nullptr) {
            PRINT_HILOGE("sizeChoice get nullptr!");
            return;
        }
        std::string id = PrintPageSize::MatchPageSize(pwgSize.map.pwg);
        PrintPageSize dst;
        if (!id.empty()) {
            PrintPageSize::FindPageSizeById(id, dst);
        } else {
            dst = PrintPageSize(sizeChoice->text, pwgSize.map.pwg,
                round(pwgSize.width * HUNDRED_OF_MILLIMETRE_TO_INCH / ONE_HUNDRED),
                round(pwgSize.length * HUNDRED_OF_MILLIMETRE_TO_INCH / ONE_HUNDRED));
        }
        supportedPageSizes.emplace_back(dst);

        mediaSizeMapDefaultLanguage[pwgSize.map.pwg] = sizeChoice->text;
        mediaSizeMapCNLanguage[pwgSize.map.pwg] = GetCNFromPpdAttr(ppd, "PageSize",
            sizeChoice->choice);
    }
    mediaSizeMap["default"] = mediaSizeMapDefaultLanguage;
    mediaSizeMap["zh_CN"] = mediaSizeMapCNLanguage;
    printerCaps.SetSupportedPageSize(supportedPageSizes);
    Utf8Sanitize(mediaSizeMap, "mediaSizeMap");   // D5 exit sanitize
    printerCaps.SetPrinterAttrNameAndValue("mediaSizeMap", PrintJsonUtil::WriteString(mediaSizeMap).c_str());
    FindDefaultPageSize(ppdCache, sizeOption, printerCaps);
}

void ParseDuplexModeAttributesFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    _ppd_cache_t *ppdCache = ppd->cache;
    std::vector<DuplexModeCode> supportedDuplexModeList = { DUPLEX_MODE_ONE_SIDED };
    if (ppdCache->sides_2sided_long) {
        supportedDuplexModeList.emplace_back(DUPLEX_MODE_TWO_SIDED_LONG_EDGE);
    }
    if (ppdCache->sides_2sided_short) {
        supportedDuplexModeList.emplace_back(DUPLEX_MODE_TWO_SIDED_SHORT_EDGE);
    }
    printerCaps.SetSupportedDuplexMode(std::vector<uint32_t>(supportedDuplexModeList.begin(),
        supportedDuplexModeList.end()));
    if (static_cast<int>(supportedDuplexModeList.size()) <= 1) {
        printerCaps.SetDuplexMode((uint32_t)DUPLEX_MODE_ONE_SIDED);
    } else {
        printerCaps.SetDuplexMode((uint32_t)DUPLEX_MODE_TWO_SIDED_LONG_EDGE);
    }
    std::string duplexModeJson = ConvertListToJson<DuplexModeCode>(supportedDuplexModeList, ConvertDuplexModeToJson);
    printerCaps.SetPrinterAttrNameAndValue("sides-supported", duplexModeJson.c_str());
    // find default duplex mode
    ppd_option_t *duplex = nullptr;
    DuplexModeCode code = DUPLEX_MODE_ONE_SIDED;
    const std::vector<std::string> duplexOptions = { "Duplex", "EFDuplex", "EFDuplexing", "KD03Duplex", "JCLDuplex" };
    for (const auto& option : duplexOptions) {
        duplex = ppdFindOption(ppd, option.c_str());
        if (duplex != nullptr) {
            break;
        }
    }
    // save duplex default option
    if (duplex && duplex->num_choices > 1 && duplex->defchoice != nullptr) {
        if (!strcmp(duplex->defchoice, "DuplexTumble"))
            code = DUPLEX_MODE_TWO_SIDED_SHORT_EDGE;
        else if (!strcmp(duplex->defchoice, "DuplexNoTumble"))
            code = DUPLEX_MODE_TWO_SIDED_LONG_EDGE;
    }
    uint32_t value = static_cast<uint32_t>(code);
    printerCaps.SetPrinterAttrNameAndValue("sides-default", std::to_string(value).c_str());
}

bool FillMediaTypeEntries(ppd_file_t *ppd, ppd_option_t *typeOption, _ppd_cache_t *ppdCache,
    Json::Value &jsonArrayDefaultLanguage, Json::Value &jsonArrayCNLanguage,
    Json::Value &jsonArrayOld, std::vector<std::string> &supportedMediaTypeList)
{
    if (ppdCache->types == nullptr) {
        PRINT_HILOGE("ppdCache types is nullptr!");
        return false;
    }
    for (int i = 0; i < ppdCache->num_types; i++) {
        if (ppdCache->types[i].ppd == nullptr) {
            PRINT_HILOGE("ppdCache types[%{public}d] ppd is nullptr!", i);
            return false;
        }
        ppd_choice_t *typeChoice = ppdFindChoice(typeOption, ppdCache->types[i].ppd);
        if (typeChoice == nullptr) {
            PRINT_HILOGE("typeChoice is nullptr!");
            return false;
        }
        jsonArrayDefaultLanguage[ppdCache->types[i].pwg] = typeChoice->text;
        jsonArrayCNLanguage[ppdCache->types[i].pwg] = GetCNFromPpdAttr(ppd, "MediaType",
            typeChoice->choice);
        // compatible with Spooler USB
        jsonArrayOld.append(ppdCache->types[i].pwg);
        supportedMediaTypeList.emplace_back(std::string(ppdCache->types[i].pwg));
    }
    return true;
}

void ApplyMediaTypeAttributes(PrinterCapability &printerCaps,
    const std::vector<std::string> &supportedMediaTypeList, const Json::Value &jsonArray,
    const Json::Value &jsonArrayOld)
{
    if (supportedMediaTypeList.empty()) {
        return;
    }
    // D5 exit sanitize (local copies: params are const refs; jsonArrayOld is pwg-only
    // but passes through the same guard for uniformity)
    Json::Value sanitizedArray = jsonArray;
    Utf8Sanitize(sanitizedArray, "mediaTypeMap");
    printerCaps.SetPrinterAttrNameAndValue("mediaTypeMap", PrintJsonUtil::WriteString(sanitizedArray).c_str());
    // compatible with Spooler USB
    printerCaps.SetPrinterAttrNameAndValue("media-type-supported",
        PrintJsonUtil::WriteString(jsonArrayOld).c_str());
}

void SetMediaTypeDefault(PrinterCapability &printerCaps, _ppd_cache_t *ppdCache, ppd_option_t *typeOption)
{
    if (typeOption->defchoice == nullptr) {
        PRINT_HILOGE("typeOption->defchoice fail!");
        return;
    }
    const char *typeDefault = _ppdCacheGetType(ppdCache, typeOption->defchoice);
    if (typeDefault == nullptr) {
        PRINT_HILOGE("_ppdCacheGetType typeDefault fail! typeOption: %{public}s", typeOption->defchoice);
        return;
    }
    printerCaps.SetPrinterAttrNameAndValue("media-type-default", typeDefault);
}

void ParseMediaTypeAttributeFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    ppd_option_t *typeOption = ppdFindOption(ppd, "MediaType");
    if (typeOption == nullptr) {
        PRINT_HILOGE("ppdFindOption MediaType fail!");
        return;
    }
    _ppd_cache_t *ppdCache = ppd->cache;
    Json::Value jsonArray;
    Json::Value jsonArrayDefaultLanguage;
    Json::Value jsonArrayCNLanguage;
    // compatible with Spooler USB
    Json::Value jsonArrayOld;
    std::vector<std::string> supportedMediaTypeList;
    if (!FillMediaTypeEntries(ppd, typeOption, ppdCache, jsonArrayDefaultLanguage,
        jsonArrayCNLanguage, jsonArrayOld, supportedMediaTypeList)) {
        return;
    }
    jsonArray["default"] = jsonArrayDefaultLanguage;
    jsonArray["zh_CN"] = jsonArrayCNLanguage;
    printerCaps.SetSupportedMediaType(supportedMediaTypeList);
    ApplyMediaTypeAttributes(printerCaps, supportedMediaTypeList, jsonArray, jsonArrayOld);
    SetMediaTypeDefault(printerCaps, ppdCache, typeOption);
}

void ParseColorModeAttributesFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    std::vector<ColorModeCode> supportedColorModes = { ColorModeCode::COLOR_MODE_MONOCHROME };
    ColorModeCode defaultColor = ColorModeCode::COLOR_MODE_MONOCHROME;
    printerCaps.SetColorMode(ColorModeCode::COLOR_MODE_MONOCHROME);
    if (ppd->color_device) {
        printerCaps.SetColorMode(ColorModeCode::COLOR_MODE_COLOR);
        supportedColorModes.emplace_back(ColorModeCode::COLOR_MODE_COLOR);
        defaultColor = ColorModeCode::COLOR_MODE_COLOR;
    }
    printerCaps.SetSupportedColorMode(std::vector<uint32_t>(supportedColorModes.begin(), supportedColorModes.end()));

    std::string keyword = "print-color-mode-supported";
    std::string colorModeJson = ConvertListToJson<ColorModeCode>(supportedColorModes, ConvertColorModeToJson);
    printerCaps.SetPrinterAttrNameAndValue(keyword.c_str(), colorModeJson.c_str());

    uint32_t mode = static_cast<uint32_t>(defaultColor);
    printerCaps.SetPrinterAttrNameAndValue("defaultColorMode", std::to_string(mode).c_str());
}

void ParseQualityAttributesFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    std::vector<PrintQualityCode> supportedQualitiesList;
    ppd_option_t *outputMode = ppdFindOption(ppd, "OutputMode");
    if (!outputMode) {
        outputMode = ppdFindOption(ppd, "cupsPrintQuality");
    }
    if (outputMode) {
        if (ppdFindChoice(outputMode, "draft") || ppdFindChoice(outputMode, "fast")) {
            supportedQualitiesList.emplace_back(PrintQualityCode::PRINT_QUALITY_DRAFT);
        }
        supportedQualitiesList.emplace_back(PrintQualityCode::PRINT_QUALITY_NORMAL);
        if (ppdFindChoice(outputMode, "best") || ppdFindChoice(outputMode, "high")) {
            supportedQualitiesList.emplace_back(PrintQualityCode::PRINT_QUALITY_HIGH);
        }
    } else {
        supportedQualitiesList = { PrintQualityCode::PRINT_QUALITY_NORMAL };
    };

    printerCaps.SetSupportedQuality(std::vector<uint32_t>(supportedQualitiesList.begin(),
        supportedQualitiesList.end()));

    // compatible with Spooler USB
    Json::Value supportedQualities;
    for (auto &quality : supportedQualitiesList) {
        Json::Value jsonObject;
        uint32_t value = static_cast<uint32_t>(quality);
        jsonObject["quality"] = value;
        supportedQualities.append(jsonObject);
    }
    std::string attrString = PrintJsonUtil::WriteString(supportedQualities);
    std::string keyword = "print-quality-supported";
    printerCaps.SetPrinterAttrNameAndValue(keyword.c_str(), attrString.c_str());
}

void SetOptionAttributeFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    Json::Value options;
    if (ppd->nickname) {
        options["make"] = ppd->nickname;
    } else if (ppd->modelname) {
        options["make"] = ppd->modelname;
    } else if (ppd->shortnickname) {
        options["make"] = ppd->shortnickname;
    } else {
        options["make"] = "Bad PPD File";
    }

    if (ppd->manufacturer) {
        options["manufacturer"] = ppd->manufacturer;
    } else {
        options["manufacturer"] = "others";
    }

    options["ppdAvailableLanguages"] = BuildPpdAvailableLanguages(ppd);
    Json::Value cupsOptionsJson = printerCaps.GetPrinterAttrGroupJson();
    options["cupsOptions"] = cupsOptionsJson;

    Utf8Sanitize(options, "setOption");   // D5: catch-all (make/manufacturer/nickname etc.)
    std::string optionStr = PrintJsonUtil::WriteString(options);
    PRINT_HILOGD("SetOption: %{public}s", optionStr.c_str());
    printerCaps.SetOption(optionStr);
}

void ParsePrinterAttributesFromPPD(ppd_file_t *ppd, PrinterCapability &printerCaps)
{
    ParseColorModeAttributesFromPPD(ppd, printerCaps);
    ParseDuplexModeAttributesFromPPD(ppd, printerCaps);
    ParsePageSizeAttributesFromPPD(ppd, printerCaps);
    ParseQualityAttributesFromPPD(ppd, printerCaps);
    ParseMediaTypeAttributeFromPPD(ppd, printerCaps);
    SetOptionAttributeFromPPD(ppd, printerCaps);
}

// Normalizes the 2-char segment to lowercase IN PLACE; true if valid ll shape.
static bool NormalizeSegToLower(char *seg)
{
    seg[0] = static_cast<char>(tolower(static_cast<unsigned char>(seg[0])));
    seg[1] = static_cast<char>(tolower(static_cast<unsigned char>(seg[1])));
    return seg[0] >= 'a' && seg[0] <= 'z' && seg[1] >= 'a' && seg[1] <= 'z';
}

// Normalizes the 2-char segment to uppercase IN PLACE; true if valid region shape.
static bool NormalizeSegToUpper(char *seg)
{
    seg[0] = static_cast<char>(toupper(static_cast<unsigned char>(seg[0])));
    seg[1] = static_cast<char>(toupper(static_cast<unsigned char>(seg[1])));
    return seg[0] >= 'A' && seg[0] <= 'Z' && seg[1] >= 'A' && seg[1] <= 'Z';
}

// Processes a separator-delimited segment; returns false on invalid grammar.
// Updates ll/region in place; script segments are silently skipped.
static bool ProcessSegment(char *seg, size_t segIdx, std::string &ll, std::string &region)
{
    seg[segIdx] = '\0';  // terminate before read: stale tail bytes from longer segments must not leak
    if (segIdx == PPD_LANGUAGE_SEG_LEN && ll.empty()) {
        if (!NormalizeSegToLower(seg)) {
            return false;
        }
        ll = seg;
    } else if (segIdx == PPD_LANGUAGE_SCRIPT_LEN && !ll.empty()) {
        // Skip script segment (Hans, Hant, Latn, Cyrl...)
    } else if (segIdx == PPD_LANGUAGE_SEG_LEN && !ll.empty() && region.empty()) {
        if (!NormalizeSegToUpper(seg)) {
            return false;
        }
        region = seg;
    } else if (segIdx > 0) {
        return false;
    }
    return true;
}

bool NormalizePpdLanguage(const std::string &input, std::string &language)
{
    PRINT_HILOGD("NormalizePpdLanguage in: %{private}s", input.c_str());
    language.clear();
    if (input.empty() || input.size() > PPD_LANGUAGE_MAX_INPUT_LEN) {
        return false;
    }
    std::string ll;
    std::string region;
    char seg[PPD_LANGUAGE_SEG_BUF_SIZE] = {0};
    size_t segIdx = 0;
    for (size_t i = 0; i <= input.size(); i++) {
        char c = (i < input.size()) ? input[i] : '\0';
        if (c == '-' || c == '_' || c == '\0') {
            if (!ProcessSegment(seg, segIdx, ll, region)) {
                return false;
            }
            segIdx = 0;
            seg[0] = '\0';
            seg[1] = '\0';
        } else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
            if (segIdx < PPD_LANGUAGE_SEG_BUF_SIZE - 1) {
                seg[segIdx++] = c;
            } else {
                return false;
            }
        } else {
            return false;
        }
    }
    if (ll.empty()) {
        return false;
    }
    language = region.empty() ? ll : (ll + "_" + region);
    PRINT_HILOGD("NormalizePpdLanguage out ok: %{public}s", language.c_str());
    return true;
}
/* Build candidate prefixes for localized-attribute lookup: the normalized
   language itself, then its base language (ll) when a region part exists,
   matching CUPS generic declaration lines (Keyword.ll). */
static void BuildLangCandidates(const std::string &norm, std::vector<std::string> &cands)
{
    cands.push_back(norm);
    if (norm.size() > PPD_LANGUAGE_SEG_LEN && norm[PPD_LANGUAGE_SEG_LEN] == '_') {
        cands.push_back(norm.substr(0, PPD_LANGUAGE_SEG_LEN));
    }
}

/* Map normalized language -> actual localized attribute prefix in attrs
   (names stored as "ll[_CC].Keyword"). cups name lookups are currently
   case-insensitive (ppd_compare_attrs uses _cups_strcasecmp); resolving the
   verbatim prefix keeps the adapter layer keys self-consistent and the
   _ppdLocalizedAttr ll-truncation deterministic (forward defense in case
   lookup semantics become case-sensitive). */
static void BuildAttrPrefixMap(ppd_file_t *ppd, std::map<std::string, std::string> &byNorm)
{
    for (int i = 0; i < ppd->num_attrs; i++) {
        ppd_attr_t *attr = ppd->attrs[i];
        const char *dot = strchr(attr->name, '.');
        if (dot == nullptr) {
            continue;
        }
        size_t plen = static_cast<size_t>(dot - attr->name);
        if (plen != PPD_LANGUAGE_SEG_LEN && plen != PPD_LANGUAGE_FULL_TAG_LEN) {
            continue;
        }
        std::string prefix(attr->name, plen);
        std::string norm;
        if (NormalizePpdLanguage(prefix, norm) && !byNorm.count(norm)) {
            byNorm[norm] = prefix;
        }
    }
}

/* First candidate with an actual attribute prefix wins; fallback keeps the
   normalized form. When no attribute line matches any candidate, each channel
   applies its own miss-placeholder rule. */
static std::string ResolveLangPrefix(const std::vector<std::string> &cands,
    const std::map<std::string, std::string> &byNorm, const std::string &norm)
{
    for (const auto &c : cands) {
        auto it = byNorm.find(c);
        if (it != byNorm.end()) {
            return it->second;
        }
    }
    return norm;
}

static bool LanguageInCupsList(ppd_file_t *ppd, const std::vector<std::string> &cands)
{
    ppd_attr_t *attr = ppdFindAttr(ppd, CUPS_LANGUAGES_KEYWORD, nullptr);
    if (attr == nullptr || attr->value == nullptr || strlen(attr->value) > SUPPORTED_LANGUAGES_MAX_VALUE_LEN) {
        return false;
    }
    std::istringstream stream(attr->value);
    std::string token;
    unsigned int consumed = 0;
    while (stream >> token) {
        if (++consumed > SUPPORTED_LANGUAGES_MAX_COUNT) {
            PRINT_HILOGW("cupsLanguages exceeds %{public}u tokens, remaining ignored in list check",
                SUPPORTED_LANGUAGES_MAX_COUNT);
            break;
        }
        std::string norm;
        if (NormalizePpdLanguage(token, norm) &&
            std::find(cands.begin(), cands.end(), norm) != cands.end()) {
            return true;
        }
    }
    return false;
}

// Parses cupsLanguages attribute value into a deduplicated, normalized array.
// Enforces SUPPORTED_LANGUAGES_MAX_VALUE_LEN and MAX_COUNT bounds.
static void ParseLanguagesFromAttr(const char *value, Json::Value &langArr)
{
    if (strlen(value) > SUPPORTED_LANGUAGES_MAX_VALUE_LEN) {
        return;
    }
    std::istringstream stream(value);
    std::string token;
    std::vector<std::string> added;
    while (stream >> token && added.size() < SUPPORTED_LANGUAGES_MAX_COUNT) {
        std::string norm;
        if (!NormalizePpdLanguage(token, norm)) {
            PRINT_HILOGW("cupsLanguages token invalid, skipped: %{public}s", token.c_str());
            continue;
        }
        if (std::find(added.begin(), added.end(), norm) == added.end()) {
            added.push_back(norm);
            langArr.append(norm);
        }
    }
    if (added.size() >= SUPPORTED_LANGUAGES_MAX_COUNT && (stream >> token)) {
        PRINT_HILOGW("cupsLanguages exceeds %{public}u entries, list truncated", SUPPORTED_LANGUAGES_MAX_COUNT);
    }
}

Json::Value BuildPpdAvailableLanguages(ppd_file_t *ppd)
{
    Json::Value langArr(Json::arrayValue);
    ppd_attr_t *attr = ppdFindAttr(ppd, CUPS_LANGUAGES_KEYWORD, nullptr);
    if (attr != nullptr && attr->value != nullptr) {
        ParseLanguagesFromAttr(attr->value, langArr);
    }
    return langArr;
}

// One advanceOptions entry for the queried language, mirroring phone-side
// GetAdvanceOptJsSingleJSFromOption exactly (Custom choice with a custom option is
// skipped wholesale; no customParam fields, no vendor rule on this tree). Language
// layer always written with "" placeholder on miss (D6); anyHit reports real translations.
static void GetLocalizedAdvanceOptJsSingle(const PpdLocale &ctx, ppd_option_t *opt,
    Json::Value &entry, bool &anyHit)
{
    Json::Value defaultChoices;
    Json::Value langChoices;
    ppd_choice_t *choices = opt->choices;
    PRINT_CHECK_NULL_RETURN_VOID(choices);
    for (int k = 0; k < opt->num_choices; k++) {
        if (choices + k == nullptr) {
            PRINT_HILOGE("PPD choice found error: %{public}s", opt->keyword);
            break;
        }
        if (!strcmp(choices[k].choice, "Custom") && ppdFindCustomOption(ctx.ppd, opt->keyword)) {
            PRINT_HILOGI("Ignore Custom PPD Choice: %{public}s", opt->keyword);
            continue;
        }
        defaultChoices[choices[k].choice] = choices[k].text;
        bool found = false;
        const char *locText = GetLocalizedText(ctx, opt->keyword,
            choices[k].choice, found);
        // D6: miss token -> "" (not the default text) so the app can distinguish
        // an inline translation from a fallback; default layer already carries the text.
        langChoices[choices[k].choice] = Json::Value(locText);
        if (found) {
            anyHit = true;
        }
    }
    entry["choice"]["default"] = defaultChoices;
    entry["choice"][ctx.language] = langChoices;
    entry["optionText"]["default"] = opt->text;
    bool foundText = false;
    const char *locOptText = GetLocalizedText(ctx, "Translation",
        opt->keyword, foundText);
    entry["optionText"][ctx.language] = Json::Value(locOptText);
    if (foundText) {
        anyHit = true;
    }
}

// advanceOptions for the queried language: content set, exclusion rules, entry shape
// and max-count guard mirror GetAdvanceOptionsFromPPD (pre-populated capability)
// exactly - baseOptionStr excluded, PickMany skipped, vendor+custom entry skipped;
// the always-written language layer (miss -> "" placeholder, D6) is the only supplement.
static void BuildLocalizedAdvanceOptions(const PpdLocale &ctx,
    Json::Value &advanceOptJs, bool &hasTranslation)
{
    for (ppd_option_t *opt = (ppd_option_t*)cupsArrayFirst(ctx.ppd->options);
        opt != nullptr; opt = (ppd_option_t*)cupsArrayNext(ctx.ppd->options)) {
        if (advanceOptJs.size() > ADVANCE_OPTION_MAXLENGTH) {
            PRINT_HILOGE("AdvanceOption size is over max length!");
            break;
        }
        if (std::find(baseOptionStr.begin(), baseOptionStr.end(),
            string(opt->keyword)) != baseOptionStr.end()) {
            continue;
        }
        if (opt->ui == PPD_UI_PICKMANY) {
            PRINT_HILOGW("PPD_UI_PICKMANY Found: %{public}s", opt->keyword);
            continue;
        }
        Json::Value entry;
        bool anyHit = false;
        entry["keyword"] = opt->keyword;
        GetLocalizedAdvanceOptJsSingle(ctx, opt, entry, anyHit);
        if (anyHit) {
            hasTranslation = true;
        }
        entry["uiType"] = opt->ui;
        advanceOptJs.append(entry);
    }
}

static void BuildLocalizedMediaSizeMap(const PpdLocale &ctx,
    Json::Value &mediaSizeMap, bool &hasTranslation)
{
    _ppd_cache_t *ppdCache = ctx.ppd->cache;
    if (ppdCache == nullptr || ppdCache->sizes == nullptr) {
        return;
    }
    ppd_option_t *sizeOption = ppdFindOption(ctx.ppd, "PageSize");
    Json::Value built;
    bool anyHit = false;
    for (int i = 0; i < ppdCache->num_sizes; i++) {
        pwg_size_t pwgSize = ppdCache->sizes[i];
        ppd_choice_t *sizeChoice = ppdFindChoice(sizeOption, pwgSize.map.ppd);
        if (sizeChoice == nullptr) {
            PRINT_HILOGE("sizeChoice null: drop whole mediaSizeMap");
            return;
        }
        Json::Value entry;
        entry["default"] = sizeChoice->text;
        bool found = false;
        const char *locSize = GetLocalizedText(ctx, "PageSize", sizeChoice->choice, found);
        entry[ctx.language] = Json::Value(locSize);   // D6: miss 返回 ""，键恒写
        if (found) {
            anyHit = true;
        }
        built[pwgSize.map.pwg] = entry;
    }
    mediaSizeMap = built;
    if (anyHit) {
        hasTranslation = true;
    }
}

// mediaTypeMap for the queried language. Mirrors pre-populated ParseMediaTypeAttributes
// incl. its fail-fast rule (D3): a malformed cache entry drops the WHOLE map (key then
// absent from the response, same shape as capability). Language layer always written
// with per-token "" placeholder on miss (D6, supersedes D1 fallback).
static void BuildLocalizedMediaTypeMap(const PpdLocale &ctx,
    Json::Value &mediaTypeMap, bool &hasTranslation)
{
    _ppd_cache_t *ppdCache = ctx.ppd->cache;
    if (ppdCache == nullptr || ppdCache->types == nullptr) {
        return;
    }
    ppd_option_t *typeOption = ppdFindOption(ctx.ppd, "MediaType");
    Json::Value built;
    bool anyHit = false;
    for (int i = 0; i < ppdCache->num_types; i++) {
        if (ppdCache->types[i].ppd == nullptr) {
            PRINT_HILOGE("types[%{public}d].ppd null: drop whole mediaTypeMap", i);
            return;
        }
        ppd_choice_t *typeChoice = ppdFindChoice(typeOption, ppdCache->types[i].ppd);
        if (typeChoice == nullptr) {
            PRINT_HILOGE("typeChoice null: drop whole mediaTypeMap");
            return;
        }
        Json::Value entry;
        entry["default"] = typeChoice->text;
        bool found = false;
        const char *locType = GetLocalizedText(ctx, "MediaType", typeChoice->choice, found);
        entry[ctx.language] = Json::Value(locType);   // D6: miss 返回 ""，键恒写
        if (found) {
            anyHit = true;
        }
        built[ppdCache->types[i].pwg] = entry;
    }
    mediaTypeMap = built;
    if (anyHit) {
        hasTranslation = true;
    }
}

// Assembled JSON parts from all builders, consumed by BuildLocalizedResultJson.
struct LocalizedResultParts {
    Json::Value advanceOptJs;
    Json::Value mediaSizeMap;
    Json::Value mediaTypeMap;
};

static int32_t BuildLocalizedResultJson(const std::string &language,
    const LocalizedResultParts &parts, std::string &resultJson)
{
    Json::Value rootJs;
    rootJs["language"] = language;
    rootJs["advanceOptions"] = parts.advanceOptJs;
    if (!parts.mediaSizeMap.empty()) {
        rootJs["mediaSizeMap"] = parts.mediaSizeMap;  // dropped/empty -> key absent like capability
    }
    if (!parts.mediaTypeMap.empty()) {
        rootJs["mediaTypeMap"] = parts.mediaTypeMap;  // D3: empty (dropped) -> key absent like capability
    }
    // D5: sanitize UTF-8 before serialization (cups may hard-truncate multi-byte
    // PPD text at the 80-byte field boundary, leaving a dangling sequence).
    Utf8Sanitize(rootJs, "query-result");
    resultJson = PrintJsonUtil::WriteStringUTF8(rootJs);
    return E_PRINT_NONE;
}

// Synchronous on-demand query: opens PPD with _PPD_LOCALIZATION_ALL, validates
// language against cupsLanguages list, builds JSON from inline attributes only.
bool QueryPpdAvailableLanguagesFromFile(const std::string &resolvedPpdFilePath, Json::Value &langs)
{
    if (resolvedPpdFilePath.empty()) {
        PRINT_HILOGW("ppd file path is empty");
        return false;
    }
    /* DEFAULT view is sufficient here: only the non-localized cupsLanguages
       attribute is read; localized (ll.) lines are irrelevant to this query. */
    ppd_file_t *ppd = ppdOpenFile(resolvedPpdFilePath.c_str());
    if (ppd == nullptr) {
        PRINT_HILOGE("open ppd file failed: %{private}s", resolvedPpdFilePath.c_str());
        return false;
    }
    langs = BuildPpdAvailableLanguages(ppd);
    ppdClose(ppd);
    return true;
}

int32_t GetLocalizedStringsFromPpd(const std::string &resolvedPpdFilePath,
    const std::string &language, std::string &resultJson)
{
    resultJson.clear();
    // Entry contract: caller tag stays verbatim (echoed as response key); normalization
    // is internal, feeding the candidate chain exact -> base-language fallback,
    // resolved against the actual localized attribute prefixes in this PPD.
    std::string normalizedLanguage;
    if (!NormalizePpdLanguage(language, normalizedLanguage)) {
        PRINT_HILOGE("GetLocalizedStringsFromPpd invalid language format");
        return E_PRINT_INVALID_PARAMETER;
    }
    std::vector<std::string> langCands;
    BuildLangCandidates(normalizedLanguage, langCands);
    ppd_file_t *ppd = _ppdOpenFile(resolvedPpdFilePath.c_str(), _PPD_LOCALIZATION_ALL);
    if (ppd == nullptr) {
        PRINT_HILOGE("Open PPD file failed");
        return E_PRINT_FILE_IO;
    }
    if (!LanguageInCupsList(ppd, langCands)) {
        PRINT_HILOGE("Language not in cupsLanguages list, language: %{private}s", language.c_str());
        ppdClose(ppd);
        return E_PRINT_INVALID_PARAMETER;
    }
    std::map<std::string, std::string> prefixByNorm;
    BuildAttrPrefixMap(ppd, prefixByNorm);
    std::string langPrefix = ResolveLangPrefix(langCands, prefixByNorm, normalizedLanguage);
    ppd->cache = _ppdCacheCreateWithPPD(ppd);
    if (ppd->cache == nullptr) {
        PRINT_HILOGE("PPDCacheCreateWithPPD failed");
        ppdClose(ppd);
        return E_PRINT_FILE_IO;
    }
    PpdLocale ctx = {ppd, language, langPrefix};
    LocalizedResultParts parts;
    bool hasTranslation = false;
    BuildLocalizedAdvanceOptions(ctx, parts.advanceOptJs, hasTranslation);
    BuildLocalizedMediaSizeMap(ctx, parts.mediaSizeMap, hasTranslation);
    BuildLocalizedMediaTypeMap(ctx, parts.mediaTypeMap, hasTranslation);
    ppdClose(ppd);
    if (!hasTranslation) {
        PRINT_HILOGI("No translation found for language: %{private}s", language.c_str());
        return E_PRINT_NONE;
    }
    return BuildLocalizedResultJson(language, parts, resultJson);
}

int32_t QueryPrinterCapabilityFromPPDFile(PrinterCapability &printerCaps, const std::string &ppdFilePath)
{
    PRINT_HILOGI("QueryPrinterCapabilityFromPPDFile start %{private}s", ppdFilePath.c_str());
    /* 与按需查询同视图：ALL 装载全部本地化属性行，_ppdLocalizedAttr 以显式
     * ll_CC 查询、不依赖进程 locale；本地化行以 ll. 前缀独立存于 attrs，
     * 不写回 option/choice 文本，default 层无污染。替代 setlocale 侧信道
     * （进程全局态、无 zh locale 设备 setlocale 与 _ppdOpen 双重硬失败）。*/
    ppd_file_t *ppd = _ppdOpenFile(ppdFilePath.c_str(), _PPD_LOCALIZATION_ALL);
    if (ppd == nullptr) {
        PRINT_HILOGE("Open PPD file failed");
        return E_PRINT_FILE_IO;
    }

    ppd->cache = _ppdCacheCreateWithPPD(ppd);
    if (ppd->cache == nullptr) {
        PRINT_HILOGE("PPDCacheCreateWithPPD failed");
        ppdClose(ppd);
        return E_PRINT_FILE_IO;
    }
    GetAdvanceOptionsFromPPD(ppd, printerCaps);
    ParsePrinterAttributesFromPPD(ppd, printerCaps);

    ppdClose(ppd);
    return E_PRINT_NONE;
}

bool ConvertOptionAndChoiceNameToPpd(ppd_file_t *ppd, const std::string &type, const std::string &val,
    std::string &optName, std::string &choiceName)
{
    ppd_option_t *ppdOption = nullptr;
    const CupsOptionInfo *optInf = nullptr;
    auto optRange = CUPS_PPD_FIELD_MMAP.equal_range(type);
    for (auto it = optRange.first; it != optRange.second; ++it) {
        ppdOption = ppdFindOption(ppd, it->second.name.c_str());
        if (ppdOption != nullptr) {
            optInf = &it->second;
            break;
        }
    }

    if (ppdOption == nullptr) {
        optName = type;
        choiceName = val;
        return false;
    }

    optName = optInf->name;
    auto choiceRange = optInf->choiceMmap.equal_range(val);
    for (auto it = choiceRange.first; it != choiceRange.second; ++it) {
        ppd_choice_t *ppdChoice = ppdFindChoice(ppdOption, it->second.c_str());
        if (ppdChoice != nullptr) {
            choiceName = it->second;
            return true;
        }
    }

    if (PPD_OPT_NAME_PAGESIZE == ppdOption->keyword) {
        // Convert Human-readable page size name to PPD name
        for (int i = 0; i < ppdOption->num_choices; ++i) {
            if (val == ppdOption->choices[i].text) {
                choiceName = ppdOption->choices[i].choice;
                return true;
            }
        }
    }

    choiceName = val;
    return false;
}

int32_t MarkPpdOption(ppd_file_t *ppd, const std::string &type, const std::string &val)
{
    std::string optName;
    std::string choiceName;
    ConvertOptionAndChoiceNameToPpd(ppd, type, val, optName, choiceName);

    return ppdMarkOption(ppd, optName.c_str(), choiceName.c_str());
}

int32_t CheckPpdConflicts(ppd_file_t *ppd, const std::string &type,
    const std::string &val, std::vector<std::string>& conflictTypes)
{
    conflictTypes.clear();
    std::string optName;
    std::string choiceName;
    ConvertOptionAndChoiceNameToPpd(ppd, type, val, optName, choiceName);

    cups_option_t *conflictOptions = nullptr;
    int32_t conflictsNum = cupsGetConflicts(ppd, optName.c_str(), choiceName.c_str(), &conflictOptions);
    for (int32_t idx = 0; idx < conflictsNum; ++idx) {
        if (optName == conflictOptions[idx].name) {
            continue;
        }

        auto it = MAP_CUPS_OPTNAME_TO_TYPE.find(conflictOptions[idx].name);
        if (it != MAP_CUPS_OPTNAME_TO_TYPE.end()) {
            conflictTypes.emplace_back(it->second);
        } else {
            conflictTypes.emplace_back(conflictOptions[idx].name);
        }
    }

    if (conflictOptions != nullptr) {
        cupsFreeOptions(conflictsNum, conflictOptions);
    }

    return conflictsNum;
}

}