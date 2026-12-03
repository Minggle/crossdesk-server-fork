#include "account/account_service.h"
#include <atomic>
#include <filesystem>
#include <iostream>
#include <thread>
#include <vector>

using json = nlohmann::json;
int main() {
  int failures = 0, sequence = 0;
  auto expect = [&](bool ok, const char* label) {
    if (!ok) { std::cerr << "FAIL: " << label << '\n'; ++failures; }
  };
  const auto path = std::filesystem::temp_directory_path() /
      ("crossdesk-accounts-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".db");
  int64_t now = 1800000000;
  {
    DeviceDBManager devices(path.string());
    auto controller = devices.AddDevice("", ""), host = devices.AddDevice("", ""), other = devices.AddDevice("", "");
    devices.SetDeviceOnline(host.device_id, true);
    devices.UpdateDeviceClientInfo(host.device_id, "1.8.0", "linux");
    auto limiter = std::make_shared<DeviceAuthLimiter>();
    AccountService accounts(path.string(), &devices, limiter, [&] { return now; });
    auto call = [&](std::string action, json args, std::string device = "", std::string source = "") {
      args["type"] = "account_request"; args["request_id"] = std::to_string(++sequence); args["action"] = action;
      return accounts.Handle(args, device.empty() ? controller.device_id : device,
                             source.empty() ? "source-" + std::to_string(sequence) : source);
    };
    auto request = json{{"username", "AccountOwner"}, {"password", "test-account-password"}};
    auto alice = call("register", request);
    expect(alice.value("ok", false) && alice["user"]["username"] == "accountowner", "registration canonicalizes username");
    const std::string token = alice.value("token", "");
    expect(token.size() == 64, "session uses 256 bits of entropy");
    expect(call("register", request)["error"] == "username_unavailable", "duplicate username rejected");
    expect(call("register", {{"username", "a'b"}, {"password", "test-account-password"}})["error"] == "invalid_username", "SQL and malformed username rejected");
    expect(call("register", {{"username", "short"}, {"password", "123"}})["error"] == "invalid_password", "short password rejected");
    expect(call("resume", {{"token", token}}).value("ok", false), "session resume works");
    expect(call("resume", {{"token", token}}, other.device_id)["error"] == "session_expired", "stolen token on another device rejected");
    expect(accounts.Handle({{"request_id", "x"}, {"action", "list"}, {"token", token}}, "", "ip")["error"] == "device_authentication_required", "unverified device rejected");
    auto bob = call("register", {{"username", "bob"}, {"password", "bob-account-password"}}, other.device_id);
    const std::string bob_token = bob.value("token", "");
    auto linked = call("bind", {{"token", token}, {"device_id", controller.device_id}, {"label", "本机"}});
    expect(linked.value("ok", false) && linked["devices"].size() == 1, "explicit local device binding");
    expect(call("bind", {{"token", token}, {"device_id", host.device_id}, {"device_password", "wrong"}})["error"] == "invalid_device_credentials", "remote binding needs correct password");
    linked = call("bind", {{"token", token}, {"device_id", host.device_id}, {"device_password", host.password}, {"label", "办公室"}});
    expect(linked.value("ok", false) && linked["devices"].size() == 2, "verified remote binding");
    auto repeat = call("bind", {{"token", token}, {"device_id", host.device_id}, {"device_password", host.password}});
    expect(repeat.value("ok", false) && repeat["devices"].size() == 2, "binding idempotent");
    expect(call("list", {{"token", bob_token}}, other.device_id)["devices"].empty(), "account device lists isolated");
    expect(call("bind", {{"token", bob_token}, {"device_id", host.device_id}, {"device_password", host.password}}, other.device_id)["error"] == "device_already_linked", "another user cannot take ownership even knowing device password");
    for (auto action : {"rename", "unbind", "connect"})
      expect(call(action, {{"token", bob_token}, {"device_id", host.device_id}, {"label", "attack"}}, other.device_id)["error"] == "device_not_linked", "ownership enforced on all actions");
    auto renamed = call("rename", {{"token", token}, {"device_id", host.device_id}, {"label", "工作电脑"}});
    expect(renamed.value("ok", false) && renamed["devices"][0]["label"] == "工作电脑" &&
        renamed["devices"][0]["platform"] == "linux" && renamed["devices"][0]["online"] == true, "device metadata and label");
    auto ticket = [&] { return call("connect", {{"token", token}, {"device_id", host.device_id}}).value("ticket", ""); };
    auto value = ticket();
    expect(value.size() == 69, "ticket issued for owned online target");
    expect(!accounts.ConsumeTicket(value, host.device_id, other.device_id), "ticket bound to controller");
    expect(!accounts.ConsumeTicket(value, other.device_id, controller.device_id), "ticket bound to target");
    expect(accounts.ConsumeTicket(value, host.device_id, controller.device_id), "ticket usable once");
    expect(!accounts.ConsumeTicket(value, host.device_id, controller.device_id), "ticket replay rejected");
    value = ticket(); now += 61;
    expect(!accounts.ConsumeTicket(value, host.device_id, controller.device_id), "ticket expires");
    value = ticket(); auto newer = ticket();
    expect(!accounts.ConsumeTicket(value, host.device_id, controller.device_id), "new ticket replaces previous ticket");
    expect(accounts.ConsumeTicket(newer, host.device_id, controller.device_id), "replacement ticket works");
    value = ticket();
    expect(call("unbind", {{"token", token}, {"device_id", host.device_id}}).value("ok", false), "unbind succeeds");
    expect(!accounts.ConsumeTicket(value, host.device_id, controller.device_id), "unbind revokes outstanding ticket");
    call("bind", {{"token", token}, {"device_id", host.device_id}, {"device_password", host.password}});
    devices.SetDeviceOnline(host.device_id, false);
    expect(call("connect", {{"token", token}, {"device_id", host.device_id}})["error"] == "device_offline", "offline device explicit error");
    devices.SetDeviceOnline(host.device_id, true);
    {
      AccountService restarted(path.string(), &devices, limiter, [&] { return now; });
      auto state = restarted.Handle({{"action", "list"}, {"request_id", "restart"}, {"token", token}}, controller.device_id, "restart");
      expect(state.value("ok", false) && state["devices"].size() == 2, "accounts sessions and associations survive service restart");
    }
    value = ticket();
    expect(call("logout", {{"token", token}}).value("ok", false), "logout works");
    expect(!accounts.ConsumeTicket(value, host.device_id, controller.device_id), "logout revokes tickets");
    expect(call("list", {{"token", token}})["error"] == "session_expired", "logged out token invalid");
    auto relogin = call("login", request);
    const auto new_token = relogin.value("token", "");
    auto second_login = call("login", request, host.device_id);
    expect(call("password", {{"token", new_token}, {"current_password", "wrong-password"}, {"new_password", "new-account-password"}})["error"] == "invalid_credentials", "password change reauth required");
    expect(call("password", {{"token", new_token}, {"current_password", "test-account-password"}, {"new_password", "new-account-password"}}).value("ok", false), "password changed");
    expect(call("resume", {{"token", new_token}})["error"] == "session_expired", "password change invalidates current session");
    expect(call("resume", {{"token", second_login.value("token", "")}}, host.device_id)["error"] == "session_expired", "password change invalidates other device session");
    expect(call("login", request)["error"] == "invalid_credentials", "old password rejected");
    request["password"] = "new-account-password";
    auto final_login = call("login", request);
    expect(final_login.value("ok", false), "new password works");
    now += 31 * 24 * 3600;
    expect(call("resume", {{"token", final_login.value("token", "")}})["error"] == "session_expired", "session expiration enforced");
    for (int i = 0; i < 5; ++i) call("login", {{"username", "accountowner"}, {"password", "wrong-password"}}, controller.device_id, "attacker");
    expect(call("login", request, controller.device_id, "attacker")["error"] == "rate_limited", "brute force cooldown");
    expect(call("login", request, controller.device_id, "legitimate").value("ok", false), "attacker cannot lock other sources out");
    devices.RemoveDevice(host.device_id);
    auto current = call("login", request);
    auto after_remove = call("list", {{"token", current.value("token", "")}});
    expect(after_remove.value("ok", false) && after_remove["devices"].size() == 1, "device deletion cleans account associations");
    auto malformed = accounts.Handle({{"request_id", 123}, {"action", "login"}}, controller.device_id, "bad");
    expect(malformed["error"] == "invalid_request", "malformed fields do not crash");
    expect(call("unknown_op", {{"token", current.value("token", "")}})["error"] == "invalid_action", "unknown action rejected");
    expect(call("rename", {{"token", current.value("token", "")}, {"device_id", controller.device_id}, {"label", "bad\nlabel"}})["error"] == "invalid_label", "control chars in label rejected");
    expect(call("connect", {{"token", current.value("token", "")}, {"device_id", controller.device_id}})["error"] == "cannot_connect_self", "cannot connect to self");
    expect(call("rename", {{"token", current.value("token", "")}, {"device_id", "999999999"}, {"label", "missing"}})["error"] == "device_not_found", "missing device rejected");

    // Concurrency checks: duplicate registration, device ownership race, ticket single-use race.
    {
      std::atomic<int> reg_ok{0}, reg_conflict{0};
      std::vector<std::thread> workers;
      for (int idx = 0; idx < 4; ++idx) {
        workers.emplace_back([&, idx] {
          auto res = accounts.Handle(
              {{"type", "account_request"}, {"request_id", "creg-" + std::to_string(idx)},
               {"action", "register"}, {"username", "RaceUser"}, {"password", "race-user-password"}},
              controller.device_id, "race-reg-" + std::to_string(idx));
          if (res.value("ok", false)) ++reg_ok;
          else if (res.value("error", "") == "username_unavailable") ++reg_conflict;
        });
      }
      for (auto& worker : workers) worker.join();
      expect(reg_ok == 1 && reg_conflict == 3, "concurrent registration allows exactly one owner");
    }
    {
      auto shared_target = devices.AddDevice("", "");
      devices.SetDeviceOnline(shared_target.device_id, true);
      auto race_a = call("register", {{"username", "race-owner-a"}, {"password", "race-owner-a-pass"}}, controller.device_id);
      auto race_b = call("register", {{"username", "race-owner-b"}, {"password", "race-owner-b-pass"}}, other.device_id);
      std::atomic<int> bind_ok{0}, bind_conflict{0};
      std::thread ta([&] {
        auto res = accounts.Handle(
            {{"type", "account_request"}, {"request_id", "cbind-a"}, {"action", "bind"},
             {"token", race_a.value("token", "")}, {"device_id", shared_target.device_id},
             {"device_password", shared_target.password}, {"label", "A"}},
            controller.device_id, "race-bind-a");
        if (res.value("ok", false)) ++bind_ok;
        else if (res.value("error", "") == "device_already_linked") ++bind_conflict;
      });
      std::thread tb([&] {
        auto res = accounts.Handle(
            {{"type", "account_request"}, {"request_id", "cbind-b"}, {"action", "bind"},
             {"token", race_b.value("token", "")}, {"device_id", shared_target.device_id},
             {"device_password", shared_target.password}, {"label", "B"}},
            other.device_id, "race-bind-b");
        if (res.value("ok", false)) ++bind_ok;
        else if (res.value("error", "") == "device_already_linked") ++bind_conflict;
      });
      ta.join(); tb.join();
      expect(bind_ok == 1 && bind_conflict == 1, "concurrent device bind grants exactly one account");
      auto owner_token = call("list", {{"token", race_a.value("token", "")}}, controller.device_id)["devices"].size() == 1
          ? race_a.value("token", "") : race_b.value("token", "");
      auto owner_dev = owner_token == race_a.value("token", "") ? controller.device_id : other.device_id;
      auto race_ticket = call("connect", {{"token", owner_token}, {"device_id", shared_target.device_id}}, owner_dev).value("ticket", "");
      std::atomic<int> consumed{0};
      std::vector<std::thread> consumers;
      for (int idx = 0; idx < 6; ++idx) {
        consumers.emplace_back([&] {
          if (accounts.ConsumeTicket(race_ticket, shared_target.device_id, owner_dev)) ++consumed;
        });
      }
      for (auto& worker : consumers) worker.join();
      expect(consumed == 1, "concurrent ticket consumption succeeds exactly once");
    }
  }
  std::filesystem::remove(path);
  std::filesystem::remove(path.string() + "-wal");
  std::filesystem::remove(path.string() + "-shm");
  if (!failures) std::cout << "PASS account lifecycle, isolation, device ownership, ticket replay/expiry/revocation, persistence and throttling\n";
  return failures ? 1 : 0;
}
