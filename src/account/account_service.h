#ifndef CROSSDESK_ACCOUNT_SERVICE_H
#define CROSSDESK_ACCOUNT_SERVICE_H

#include <functional>
#include <mutex>
#include <nlohmann/json.hpp>
#include <sqlite3.h>
#include "device_auth_limiter.h"
#include "device_db_manager.h"

// Account requests run on a bounded worker, never the socket or signaling worker.
// Device IDs supplied here must come from verified device-key login, not JSON.
class AccountService {
 public:
  using Now = std::function<int64_t()>;
  AccountService(const std::string& path, DeviceDBManager* devices,
                 std::shared_ptr<DeviceAuthLimiter> device_limiter,
                 Now now = {});
  ~AccountService();
  AccountService(const AccountService&) = delete;
  AccountService& operator=(const AccountService&) = delete;
  nlohmann::json Handle(const nlohmann::json& request,
                       const std::string& verified_device,
                       const std::string& source);
  bool ConsumeTicket(const std::string& ticket, const std::string& target,
                     const std::string& verified_controller);

 private:
  nlohmann::json Execute(const nlohmann::json&, const std::string&, const std::string&);
  nlohmann::json List(int64_t account);
  nlohmann::json Session(int64_t account, const std::string& device);
  int64_t Authenticate(const std::string& token, const std::string& device);
  void Cleanup();
  sqlite3* db_ = nullptr;
  DeviceDBManager* devices_;
  std::shared_ptr<DeviceAuthLimiter> device_limiter_;
  DeviceAuthLimiter login_limiter_;
  CredentialWorkLimiter requests_{DeviceAuthLimiter::Clock::now, 120};
  CredentialWorkLimiter expensive_{DeviceAuthLimiter::Clock::now, 20};
  Now now_;
  std::mutex mutex_;
};
#endif
