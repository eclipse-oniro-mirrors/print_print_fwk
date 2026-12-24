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

#include <gtest/gtest.h>

#include <dlfcn.h>

#include "print_fwk_enterprise_loader.h"

using namespace OHOS::Print;

namespace {
int32_t FakeIsEnterpriseWorkspace(int32_t, bool *isEnterprise)
{
    *isEnterprise = false;
    return PRINT_FWK_ENTERPRISE_OK;
}
} // namespace

extern "C" __attribute__((visibility("default"))) const PrintFwkEnterpriseApi *GetPrintFwkEnterpriseApi(void)
{
    static const PrintFwkEnterpriseApi api = {
        1,
        FakeIsEnterpriseWorkspace,
    };
    return &api;
}

TEST(PrintFwkEnterpriseLoaderTest, ResolveApiIgnoresPreviousDlError)
{
    void *handle = dlopen(nullptr, RTLD_LAZY);
    ASSERT_NE(handle, nullptr);
    (void)dlerror();
    EXPECT_NE(dlsym(handle, "GetPrintFwkEnterpriseApi"), nullptr);
    EXPECT_EQ(dlerror(), nullptr);
    (void)dlsym(handle, "MissingPrintFwkEnterpriseSymbol");

    PrintFwkEnterpriseLoader loader;
    const PrintFwkEnterpriseApi *api = loader.ResolveApi(handle);
    ASSERT_NE(api, nullptr);
    EXPECT_EQ(api->abiVersion, 1u);
    EXPECT_EQ(dlclose(handle), 0);
}

TEST(PrintFwkEnterpriseLoaderTest, ResolveApiMissingSymbolReturnsNull)
{
    void *handle = dlopen("libc.so", RTLD_LAZY);
    ASSERT_NE(handle, nullptr);

    PrintFwkEnterpriseLoader loader;
    EXPECT_EQ(loader.ResolveApi(handle), nullptr);
    EXPECT_EQ(dlclose(handle), 0);
}
