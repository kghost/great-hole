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
