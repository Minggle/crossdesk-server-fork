#include "account_service.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <algorithm>
#include <chrono>
#include <memory>
#include <stdexcept>

namespace {
using json = nlohmann::json;
struct Failure { std::string code; int retry = 0; };
using Statement = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;
Statement Prepare(sqlite3* db, const char* sql) {
  sqlite3_stmt* stmt = nullptr;
  if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK)
    throw std::runtime_error("Account database operation failed");
  return {stmt, sqlite3_finalize};
}
void Bind(sqlite3_stmt* stmt, int n, const std::string& text) {
  if (sqlite3_bind_text(stmt, n, text.data(), static_cast<int>(text.size()), SQLITE_TRANSIENT) != SQLITE_OK)
    throw std::runtime_error("Account parameter binding failed");
}
void Bind(sqlite3_stmt* stmt, int n, int64_t value) {
  if (sqlite3_bind_int64(stmt, n, value) != SQLITE_OK)
    throw std::runtime_error("Account parameter binding failed");
}
int Step(sqlite3_stmt* stmt) {
  const int code = sqlite3_step(stmt);
  if (code != SQLITE_ROW && code != SQLITE_DONE)
    throw std::runtime_error("Account database write failed");
  return code;
}
std::string Text(sqlite3_stmt* stmt, int column) {
  const auto* value = sqlite3_column_text(stmt, column);
  return value ? reinterpret_cast<const char*>(value) : "";
}
void Exec(sqlite3* db, const char* sql) {
  if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
    throw std::runtime_error("Account schema or transaction failed");
}
struct Transaction {
  sqlite3* db;
  explicit Transaction(sqlite3* value) : db(value) { Exec(db, "BEGIN IMMEDIATE"); }
  ~Transaction() { if (db) sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr); }
  void Commit() { Exec(db, "COMMIT"); db = nullptr; }
};
std::string Hex(const unsigned char* bytes, size_t n) {
  constexpr char alphabet[] = "0123456789abcdef";
  std::string out; out.reserve(n * 2);
  for (size_t i = 0; i < n; ++i) { out += alphabet[bytes[i] >> 4]; out += alphabet[bytes[i] & 15]; }
  return out;
}
std::string Random() {
  unsigned char bytes[32];
  if (RAND_priv_bytes(bytes, sizeof(bytes)) != 1) throw std::runtime_error("Account entropy unavailable");
  auto result = Hex(bytes, sizeof(bytes));
  OPENSSL_cleanse(bytes, sizeof(bytes));
  return result;
}
std::string Digest(const std::string& text) {
  unsigned char bytes[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const unsigned char*>(text.data()), text.size(), bytes);
  return Hex(bytes, sizeof(bytes));
}
bool HexToken(const std::string& token) {
  return token.size() == 64 && std::all_of(token.begin(), token.end(), [](char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
  });
}
std::string Field(const json& j, const char* key, size_t max = 256) {
  if (!j.contains(key) || !j[key].is_string()) throw Failure{"invalid_request"};
  auto value = j[key].get<std::string>();
  if (value.size() > max || value.find('\0') != std::string::npos) throw Failure{"invalid_request"};
  return value;
}
bool Device(const std::string& value) {
  return value.size() == 9 && std::all_of(value.begin(), value.end(), [](char c) { return c >= '0' && c <= '9'; });
}
std::string Username(const json& j) {
  auto value = Field(j, "username", 32);
  if (value.size() < 3) throw Failure{"invalid_username"};
  for (auto& c : value) {
    if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'))
      throw Failure{"invalid_username"};
  }
  return value;
}
std::string Password(const json& j, const char* field) {
  auto value = Field(j, field, 128);
  if (value.size() < 10) throw Failure{"invalid_password"};
  return value;
}
std::string Label(const json& j) {
  auto value = j.contains("label") ? Field(j, "label", 128) : std::string();
  if (std::any_of(value.begin(), value.end(), [](unsigned char c) { return c < 32 || c == 127; }))
    throw Failure{"invalid_label"};
  return value;
}
}

AccountService::AccountService(const std::string& path, DeviceDBManager* devices,
    std::shared_ptr<DeviceAuthLimiter> device_limiter, Now now)
    : devices_(devices), device_limiter_(std::move(device_limiter)), now_(std::move(now)) {
  if (!now_) now_ = [] { return std::chrono::duration_cast<std::chrono::seconds>(
      std::chrono::system_clock::now().time_since_epoch()).count(); };
  if (sqlite3_open_v2(path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK) {
    if (db_) sqlite3_close(db_);
    throw std::runtime_error("Cannot open account database");
  }
  try {
    sqlite3_busy_timeout(db_, 1000);
    Exec(db_, "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON;");
    Transaction tx(db_);
    Exec(db_, R"SQL(
      CREATE TABLE IF NOT EXISTS accounts (
        id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,
        password_salt TEXT NOT NULL, password_hash TEXT NOT NULL, created_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS account_sessions (
        token_hash TEXT PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        device_id TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS account_sessions_owner ON account_sessions(account_id);
      CREATE TABLE IF NOT EXISTS account_devices (
        device_id TEXT PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        label TEXT NOT NULL, created_at INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS account_devices_owner ON account_devices(account_id);
      CREATE TABLE IF NOT EXISTS account_tickets (
        token_hash TEXT PRIMARY KEY, session_hash TEXT NOT NULL REFERENCES account_sessions(token_hash) ON DELETE CASCADE,
        device_id TEXT NOT NULL, controller_id TEXT NOT NULL, expires_at INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS account_tickets_session ON account_tickets(session_hash);
      CREATE TRIGGER IF NOT EXISTS account_device_removed AFTER DELETE ON devices BEGIN
        DELETE FROM account_devices WHERE device_id=OLD.device_id;
        DELETE FROM account_tickets WHERE device_id=OLD.device_id OR controller_id=OLD.device_id;
        DELETE FROM account_sessions WHERE device_id=OLD.device_id;
      END;
      CREATE TRIGGER IF NOT EXISTS account_session_removed AFTER DELETE ON account_sessions BEGIN
        DELETE FROM account_tickets WHERE session_hash=OLD.token_hash;
      END;
      CREATE TRIGGER IF NOT EXISTS account_device_unbound AFTER DELETE ON account_devices BEGIN
        DELETE FROM account_tickets WHERE device_id=OLD.device_id;
      END;
    )SQL");
    tx.Commit();
  } catch (...) { sqlite3_close(db_); db_ = nullptr; throw; }
}
AccountService::~AccountService() { if (db_) sqlite3_close(db_); }

void AccountService::Cleanup() {
  for (const auto* sql : {"DELETE FROM account_tickets WHERE expires_at<=?", "DELETE FROM account_sessions WHERE expires_at<=?"}) {
    auto s = Prepare(db_, sql); Bind(s.get(), 1, now_()); Step(s.get());
  }
}
int64_t AccountService::Authenticate(const std::string& token, const std::string& device) {
  if (!HexToken(token)) throw Failure{"session_expired"};
  auto s = Prepare(db_, "SELECT account_id FROM account_sessions WHERE token_hash=? AND device_id=? AND expires_at>?");
  Bind(s.get(), 1, Digest(token)); Bind(s.get(), 2, device); Bind(s.get(), 3, now_());
  if (Step(s.get()) != SQLITE_ROW) throw Failure{"session_expired"};
  return sqlite3_column_int64(s.get(), 0);
}
json AccountService::Session(int64_t account, const std::string& device) {
  const auto token = Random(); const auto expiry = now_() + 30 * 24 * 3600;
  // Re-authentication on this device replaces its earlier account session.
  auto remove = Prepare(db_, "DELETE FROM account_sessions WHERE account_id=? AND device_id=?");
  Bind(remove.get(), 1, account); Bind(remove.get(), 2, device); Step(remove.get());
  auto s = Prepare(db_, "INSERT INTO account_sessions VALUES(?,?,?,?,?)");
  Bind(s.get(), 1, Digest(token)); Bind(s.get(), 2, account); Bind(s.get(), 3, device);
  Bind(s.get(), 4, expiry); Bind(s.get(), 5, now_()); Step(s.get());
  auto user = Prepare(db_, "SELECT username FROM accounts WHERE id=?");
  Bind(user.get(), 1, account); Step(user.get());
  return {{"token", token}, {"expires_at", expiry}, {"user", {{"id", account}, {"username", Text(user.get(), 0)}}}};
}
json AccountService::List(int64_t account) {
  auto s = Prepare(db_, "SELECT a.device_id,a.label,COALESCE(p.online,0),COALESCE(p.updated_at,0),"
      "COALESCE(p.client_platform,''),COALESCE(p.client_version,'') FROM account_devices a "
      "JOIN devices d ON d.device_id=a.device_id LEFT JOIN device_presence p ON p.device_id=a.device_id "
      "WHERE a.account_id=? ORDER BY COALESCE(p.online,0) DESC,a.created_at,a.device_id LIMIT 100");
  Bind(s.get(), 1, account); json result = json::array();
  while (Step(s.get()) == SQLITE_ROW) result.push_back({{"device_id", Text(s.get(), 0)},
      {"label", Text(s.get(), 1)}, {"online", sqlite3_column_int(s.get(), 2) != 0},
      {"last_seen", sqlite3_column_int64(s.get(), 3)}, {"platform", Text(s.get(), 4)}, {"version", Text(s.get(), 5)}});
  return {{"devices", result}};
}

json AccountService::Handle(const json& request, const std::string& device, const std::string& source) {
  json response = {{"type", "account_response"}, {"ok", false}};
  try {
    if (!request.is_object() || request.dump().size() > 4096) throw Failure{"invalid_request"};
    response["request_id"] = Field(request, "request_id", 64);
    response["action"] = Field(request, "action", 32);
    if (response["request_id"] == "") throw Failure{"invalid_request"};
    if (!Device(device)) throw Failure{"device_authentication_required"};
    const auto wait = requests_.Admit(source);
    if (wait) throw Failure{"rate_limited", wait};
    response.update(Execute(request, device, source));
    response["ok"] = true;
  } catch (const Failure& failure) {
    response["error"] = failure.code;
    if (failure.retry) response["retry_after"] = failure.retry;
  } catch (const json::exception&) { response["error"] = "invalid_request";
  } catch (const std::exception&) { response["error"] = "service_unavailable"; }
  return response;
}

json AccountService::Execute(const json& j, const std::string& device, const std::string& source) {
  const auto action = Field(j, "action", 32);
  if (action == "register" || action == "login") {
    const auto username = Username(j), password = Password(j, "password");
    if (const auto wait = expensive_.Admit(source)) throw Failure{"rate_limited", wait};
    std::optional<DevicePasswordRecord> record;
    int64_t id = 0;
    {
      std::lock_guard lock(mutex_);
      Cleanup();
      auto s = Prepare(db_, "SELECT id,password_salt,password_hash FROM accounts WHERE username=?");
      Bind(s.get(), 1, username);
      if (Step(s.get()) == SQLITE_ROW) { id = sqlite3_column_int64(s.get(), 0); record = {Text(s.get(), 1), Text(s.get(), 2)}; }
    }
    if (action == "register") {
      if (id) throw Failure{"username_unavailable"};
      auto hashed = DevicePassword::Hash(password);
      if (!hashed) throw Failure{"service_unavailable"};
      std::lock_guard lock(mutex_);
      Cleanup();
      Transaction tx(db_);
      {
        auto exists = Prepare(db_, "SELECT id FROM accounts WHERE username=?");
        Bind(exists.get(), 1, username);
        if (Step(exists.get()) == SQLITE_ROW) throw Failure{"username_unavailable"};
      }
      auto s = Prepare(db_, "INSERT INTO accounts(username,password_salt,password_hash,created_at) VALUES(?,?,?,?)");
      Bind(s.get(), 1, username); Bind(s.get(), 2, hashed->salt); Bind(s.get(), 3, hashed->hash); Bind(s.get(), 4, now_()); Step(s.get());
      auto result = Session(sqlite3_last_insert_rowid(db_), device); tx.Commit(); return result;
    }
    const auto verified = login_limiter_.Verify(source, source + "\n" + username,
        [&] { return DevicePassword::Verify(record, password).has_value(); });
    if (!verified.authenticated) throw Failure{verified.retry_after ? "rate_limited" : "invalid_credentials", verified.retry_after};
    std::lock_guard lock(mutex_);
    Cleanup();
    Transaction tx(db_);
    {
      auto current = Prepare(db_, "SELECT password_salt,password_hash FROM accounts WHERE id=?");
      Bind(current.get(), 1, id);
      if (Step(current.get()) != SQLITE_ROW || !record ||
          !(DevicePasswordRecord{Text(current.get(), 0), Text(current.get(), 1)} == *record))
        throw Failure{"invalid_credentials"};
    }
    auto result = Session(id, device); tx.Commit(); return result;
  }
  const auto token = Field(j, "token", 64);
  if (action == "password") {
    const auto current = Password(j, "current_password"), replacement = Password(j, "new_password");
    if (const auto wait = expensive_.Admit(source)) throw Failure{"rate_limited", wait};
    int64_t account = 0;
    DevicePasswordRecord record;
    {
      std::lock_guard lock(mutex_);
      Cleanup();
      account = Authenticate(token, device);
      auto s = Prepare(db_, "SELECT password_salt,password_hash FROM accounts WHERE id=?");
      Bind(s.get(), 1, account);
      if (Step(s.get()) != SQLITE_ROW) throw Failure{"session_expired"};
      record = {Text(s.get(), 0), Text(s.get(), 1)};
    }
    auto verified = login_limiter_.Verify(source, "password:" + std::to_string(account),
        [&] { return DevicePassword::Verify(record, current).has_value(); });
    if (!verified.authenticated) throw Failure{verified.retry_after ? "rate_limited" : "invalid_credentials", verified.retry_after};
    auto hashed = DevicePassword::Hash(replacement);
    if (!hashed) throw Failure{"service_unavailable"};
    std::lock_guard lock(mutex_);
    Cleanup();
    Transaction tx(db_);
    if (Authenticate(token, device) != account) throw Failure{"session_expired"};
    {
      auto check = Prepare(db_, "SELECT password_salt,password_hash FROM accounts WHERE id=?");
      Bind(check.get(), 1, account);
      if (Step(check.get()) != SQLITE_ROW ||
          !(DevicePasswordRecord{Text(check.get(), 0), Text(check.get(), 1)} == record))
        throw Failure{"invalid_credentials"};
    }
    auto update = Prepare(db_, "UPDATE accounts SET password_salt=?,password_hash=? WHERE id=?");
    Bind(update.get(), 1, hashed->salt); Bind(update.get(), 2, hashed->hash); Bind(update.get(), 3, account); Step(update.get());
    auto remove = Prepare(db_, "DELETE FROM account_sessions WHERE account_id=?"); Bind(remove.get(), 1, account); Step(remove.get());
    tx.Commit(); return json::object();
  }
  if (action == "bind") {
    const auto target = Field(j, "device_id", 9);
    if (!Device(target)) throw Failure{"invalid_device"};
    const auto label = Label(j);
    std::optional<DevicePasswordRecord> verified_record;
    if (target != device) {
      const auto password = Field(j, "device_password", 256);
      {
        std::lock_guard lock(mutex_);
        Cleanup();
        Authenticate(token, device);
      }
      if (const auto wait = expensive_.Admit(source)) throw Failure{"rate_limited", wait};
      const auto manual = devices_->PasswordRiskDelay(source, device);
      if (!manual || *manual > 0) throw Failure{manual ? "rate_limited" : "service_unavailable", manual.value_or(1)};
      const auto principal = json::array({"controller", device});
      auto pair = principal; pair.push_back(target);
      auto result = device_limiter_->Verify(principal.dump(), pair.dump(), [&] {
            verified_record = devices_->ReadPassword(target);
            return DevicePassword::Verify(verified_record, password).has_value();
          }, DeviceAuthLimiter::Operation::DeviceKeyBinding);
      if (!result.authenticated) throw Failure{result.retry_after ? "rate_limited" : "invalid_device_credentials", result.retry_after};
    }
    std::lock_guard lock(mutex_);
    Cleanup();
    Transaction tx(db_);
    const auto account = Authenticate(token, device);
    {
      auto s = Prepare(db_, "SELECT password_salt,password_hash FROM devices WHERE device_id=?");
      Bind(s.get(), 1, target);
      if (Step(s.get()) != SQLITE_ROW) throw Failure{"device_not_found"};
      if (verified_record && !(DevicePasswordRecord{Text(s.get(), 0), Text(s.get(), 1)} == *verified_record))
        throw Failure{"invalid_device_credentials"};
    }
    int64_t owner = 0;
    {
      auto s = Prepare(db_, "SELECT account_id FROM account_devices WHERE device_id=?");
      Bind(s.get(), 1, target); if (Step(s.get()) == SQLITE_ROW) owner = sqlite3_column_int64(s.get(), 0);
    }
    if (owner && owner != account) throw Failure{"device_already_linked"};
    if (!owner) {
      auto count = Prepare(db_, "SELECT COUNT(*) FROM account_devices WHERE account_id=?"); Bind(count.get(), 1, account); Step(count.get());
      if (sqlite3_column_int(count.get(), 0) >= 100) throw Failure{"device_limit"};
      auto insert = Prepare(db_, "INSERT INTO account_devices VALUES(?,?,?,?)");
      Bind(insert.get(), 1, target); Bind(insert.get(), 2, account); Bind(insert.get(), 3, label); Bind(insert.get(), 4, now_()); Step(insert.get());
    }
    tx.Commit(); return List(account);
  }
  std::lock_guard lock(mutex_);
  Cleanup();
  const auto account = Authenticate(token, device);
  if (action == "resume") {
    auto s = Prepare(db_, "SELECT a.username,s.expires_at FROM accounts a JOIN account_sessions s ON s.account_id=a.id WHERE s.token_hash=?");
    Bind(s.get(), 1, Digest(token)); Step(s.get());
    return {{"user", {{"id", account}, {"username", Text(s.get(), 0)}}}, {"expires_at", sqlite3_column_int64(s.get(), 1)}};
  }
  if (action == "list") return List(account);
  if (action == "logout") {
    auto s = Prepare(db_, "DELETE FROM account_sessions WHERE token_hash=?");
    Bind(s.get(), 1, Digest(token)); Step(s.get()); return json::object();
  }
  if (action != "rename" && action != "unbind" && action != "connect") throw Failure{"invalid_action"};
  const auto target = Field(j, "device_id", 9);
  if (!Device(target)) throw Failure{"invalid_device"};
  const auto label = action == "rename" ? Label(j) : std::string();
  Transaction tx(db_);
  {
    auto s = Prepare(db_, "SELECT 1 FROM devices WHERE device_id=?");
    Bind(s.get(), 1, target);
    if (Step(s.get()) != SQLITE_ROW) throw Failure{"device_not_found"};
  }
  int64_t owner = 0;
  {
    auto s = Prepare(db_, "SELECT account_id FROM account_devices WHERE device_id=?");
    Bind(s.get(), 1, target); if (Step(s.get()) == SQLITE_ROW) owner = sqlite3_column_int64(s.get(), 0);
  }
  if (owner != account) throw Failure{"device_not_linked"};
  if (action == "rename") {
    auto s = Prepare(db_, "UPDATE account_devices SET label=? WHERE device_id=? AND account_id=?");
    Bind(s.get(), 1, label); Bind(s.get(), 2, target); Bind(s.get(), 3, account); Step(s.get());
  } else if (action == "unbind") {
    auto s = Prepare(db_, "DELETE FROM account_devices WHERE device_id=? AND account_id=?");
    Bind(s.get(), 1, target); Bind(s.get(), 2, account); Step(s.get());
  } else {
    if (target == device) throw Failure{"cannot_connect_self"};
    auto online = Prepare(db_, "SELECT online FROM device_presence WHERE device_id=?");
    Bind(online.get(), 1, target);
    if (Step(online.get()) != SQLITE_ROW || !sqlite3_column_int(online.get(), 0)) throw Failure{"device_offline"};
    const auto ticket = "cdat_" + Random(); const auto expiry = now_() + 60;
    // Only the most recent ticket for this session/target is usable.
    auto old = Prepare(db_, "DELETE FROM account_tickets WHERE session_hash=? AND device_id=?");
    Bind(old.get(), 1, Digest(token)); Bind(old.get(), 2, target); Step(old.get());
    auto s = Prepare(db_, "INSERT INTO account_tickets VALUES(?,?,?,?,?)");
    Bind(s.get(), 1, Digest(ticket)); Bind(s.get(), 2, Digest(token)); Bind(s.get(), 3, target);
    Bind(s.get(), 4, device); Bind(s.get(), 5, expiry); Step(s.get()); tx.Commit();
    return {{"ticket", ticket}, {"device_id", target}, {"expires_at", expiry}};
  }
  tx.Commit(); return List(account);
}

bool AccountService::ConsumeTicket(const std::string& ticket, const std::string& target,
                                   const std::string& controller) {
  if (ticket.rfind("cdat_", 0) != 0 || !HexToken(ticket.substr(5)) || !Device(controller)) return false;
  std::lock_guard lock(mutex_);
  try {
    Transaction tx(db_);
    auto s = Prepare(db_, "SELECT t.token_hash FROM account_tickets t JOIN account_sessions s ON s.token_hash=t.session_hash "
        "JOIN account_devices a ON a.account_id=s.account_id AND a.device_id=t.device_id "
        "JOIN devices d ON d.device_id=a.device_id WHERE t.token_hash=? AND t.device_id=? "
        "AND t.controller_id=? AND s.device_id=? AND t.expires_at>? AND s.expires_at>?");
    Bind(s.get(), 1, Digest(ticket)); Bind(s.get(), 2, target); Bind(s.get(), 3, controller);
    Bind(s.get(), 4, controller); Bind(s.get(), 5, now_()); Bind(s.get(), 6, now_());
    if (Step(s.get()) != SQLITE_ROW) return false;
    s.reset();
    auto remove = Prepare(db_, "DELETE FROM account_tickets WHERE token_hash=?");
    Bind(remove.get(), 1, Digest(ticket)); Step(remove.get()); tx.Commit(); return true;
  } catch (const std::exception&) { return false; }
}
