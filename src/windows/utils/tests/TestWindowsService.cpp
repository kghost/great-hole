#include "WindowsService.hpp"

#include <gtest/gtest.h>
#include <windows.h>

namespace gh {
namespace {

TEST(WindowsServiceTest, QueryWindowsServiceRejectsEmptyName) {
  auto result = QueryWindowsService(L"");
  EXPECT_FALSE(result.has_value());
  EXPECT_EQ(result.error(), std::make_error_code(std::errc::invalid_argument));
}

TEST(WindowsServiceTest, QueryWindowsServiceQueriesBuiltInService) {
  auto result = QueryWindowsService(L"BFE");
  if (result.has_value()) {
    EXPECT_EQ(result->ServiceName, "BFE");
    EXPECT_FALSE(result->DisplayName.empty());
    EXPECT_FALSE(result->IsKernelDriver);
    EXPECT_NE(result->State, Interface::ServiceState::Unknown);
    if (result->State == Interface::ServiceState::Running) {
      ASSERT_TRUE(result->ProcessId.has_value());
      EXPECT_GT(result->ProcessId.value(), 0U);
    }
  } else {
    EXPECT_EQ(result.error().value(), ERROR_ACCESS_DENIED);
  }
}

TEST(WindowsServiceTest, QueryWindowsServiceQueriesDnscachePid) {
  auto result = QueryWindowsService(L"Dnscache");
  if (result.has_value()) {
    EXPECT_EQ(result->ServiceName, "Dnscache");
    EXPECT_FALSE(result->IsKernelDriver);
    if (result->State == Interface::ServiceState::Running) {
      ASSERT_TRUE(result->ProcessId.has_value());
      EXPECT_GT(result->ProcessId.value(), 0U);
    }
  } else {
    EXPECT_EQ(result.error().value(), ERROR_ACCESS_DENIED);
  }
}

TEST(WindowsServiceTest, StopWindowsServiceRejectsEmptyName) {
  auto result = StopWindowsService(L"");
  EXPECT_FALSE(result.has_value());
  EXPECT_EQ(result.error(), std::make_error_code(std::errc::invalid_argument));
}

} // namespace
} // namespace gh
