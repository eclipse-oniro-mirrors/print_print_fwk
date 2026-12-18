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
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <deque>
#include <iomanip>
#include <map>
#include <optional>
#include <ostream>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>
namespace OHOS {
namespace Print {
namespace {
using JobId = std::string;
using UserId = int32_t;
using Timestamp = uint64_t;
constexpr UserId INVALID_USER_ID = -1;
constexpr size_t DEFAULT_OWNER_CAPACITY = 4096;
constexpr size_t DEFAULT_EVENT_CAPACITY = 1024;
constexpr size_t DEFAULT_JOB_ID_LENGTH = 128;
constexpr size_t MAX_QUERY_LIMIT = 1000;
constexpr uint64_t HEX_MASK = 0xFFULL;
// All timestamps are supplied by the caller, keeping integration deterministic.
enum class AuditOperation {
    kHistoryAdd,
    kHistoryDelete,
    kOwnerRegister,
    kOwnerRemove,
    kOwnerResolve,
    kMaintenance,
};
enum class RouteStatus {
    kRoutedToOwner,
    kCurrentUserMismatch,
    kSelectedUserMismatch,
    kOwnerMissing,
    kInvalidRequest,
    kRecordRejected,
    kRecordAccepted,
    kMaintenanceCompleted,
};
enum class EventSeverity {
    kDebug,
    kInfo,
    kWarning,
    kError,
};
enum class ChangeKind {
    kInserted,
    kUpdated,
    kUnchanged,
    kRejected,
};
enum class ValidationCode {
    kOk,
    kEmptyJobId,
    kJobIdTooLong,
    kInvalidJobIdCharacter,
    kInvalidOwner,
    kInvalidActor,
    kInvalidSelection,
    kInvalidOperation,
    kCapacityReached,
    kRebindDenied,
    kDuplicateJobId,
    kInvalidConfiguration,
};
struct AuditConfig {
    size_t maxOwners = DEFAULT_OWNER_CAPACITY;
    size_t maxEvents = DEFAULT_EVENT_CAPACITY;
    size_t maxJobIdLength = DEFAULT_JOB_ID_LENGTH;
    Timestamp ownerIdleTimeoutMs = 0;
    Timestamp eventRetentionMs = 0;
    bool allowOwnerRebind = false;
    bool retainRejectedEvents = true;
};
struct OwnerRecord {
    JobId jobId;
    UserId ownerUserId = INVALID_USER_ID;
    Timestamp registeredAt = 0;
    Timestamp updatedAt = 0;
    Timestamp lastSeenAt = 0;
    uint64_t revision = 1;
    bool IsIdle(Timestamp now, Timestamp timeout) const
    {
        return timeout > 0 && now >= lastSeenAt && now - lastSeenAt >= timeout;
    }
    bool OwnedBy(UserId userId) const
    {
        return ownerUserId == userId;
    }
    bool SameOwner(const OwnerRecord &other) const
    {
        return jobId == other.jobId && ownerUserId == other.ownerUserId;
    }
};
struct RegistrationRequest {
    JobId jobId;
    UserId ownerUserId = INVALID_USER_ID;
    Timestamp observedAt = 0;
};
struct RemovalRequest {
    JobId jobId;
    UserId actorUserId = INVALID_USER_ID;
    Timestamp observedAt = 0;
};
struct RouteRequest {
    JobId jobId;
    UserId currentUserId = INVALID_USER_ID;
    UserId selectedUserId = INVALID_USER_ID;
    Timestamp observedAt = 0;
    AuditOperation operation = AuditOperation::kHistoryAdd;
    static RouteRequest Addition(const JobId &jobId, UserId currentUserId, Timestamp observedAt)
    {
        RouteRequest request;
        request.jobId = jobId;
        request.currentUserId = currentUserId;
        request.observedAt = observedAt;
        request.operation = AuditOperation::kHistoryAdd;
        return request;
    }
    static RouteRequest Deletion(const JobId &jobId, UserId currentUserId, Timestamp observedAt)
    {
        RouteRequest request = Addition(jobId, currentUserId, observedAt);
        request.operation = AuditOperation::kHistoryDelete;
        return request;
    }
    bool HasExplicitSelection() const
    {
        return selectedUserId != INVALID_USER_ID;
    }
};
struct RouteEvaluation {
    RouteStatus status = RouteStatus::kInvalidRequest;
    ValidationCode validation = ValidationCode::kOk;
    UserId ownerUserId = INVALID_USER_ID;
    UserId effectiveUserId = INVALID_USER_ID;
    bool ownerFound = false;
    bool currentMatchesOwner = false;
    bool selectionMatchesOwner = false;
    bool CanUseOwnerData() const
    {
        return ownerFound && effectiveUserId == ownerUserId;
    }
    bool HasMismatch() const
    {
        return status == RouteStatus::kCurrentUserMismatch ||
            status == RouteStatus::kSelectedUserMismatch;
    }
};
struct OwnerChange {
    ChangeKind kind = ChangeKind::kRejected;
    std::optional<OwnerRecord> record;
    ValidationCode validation = ValidationCode::kOk;
    bool Accepted() const
    {
        return kind != ChangeKind::kRejected;
    }
    bool Changed() const
    {
        return kind == ChangeKind::kInserted || kind == ChangeKind::kUpdated;
    }
};
struct EventDraft {
    AuditOperation operation = AuditOperation::kMaintenance;
    RouteStatus status = RouteStatus::kMaintenanceCompleted;
    EventSeverity severity = EventSeverity::kDebug;
    JobId jobId;
    UserId ownerUserId = INVALID_USER_ID;
    UserId currentUserId = INVALID_USER_ID;
    UserId selectedUserId = INVALID_USER_ID;
    bool explicitSelection = false;
    Timestamp observedAt = 0;
    std::string detailCode;
};
struct AuditEvent : EventDraft {
    uint64_t sequence = 0;
    bool Involves(UserId userId) const
    {
        return ownerUserId == userId || currentUserId == userId || selectedUserId == userId;
    }
};
struct OwnerFilter {
    std::optional<UserId> ownerUserId;
    std::optional<Timestamp> lastSeenAtOrAfter;
    std::optional<Timestamp> lastSeenBefore;
    std::optional<uint64_t> minimumRevision;
    std::string jobIdPrefix;
    size_t offset = 0;
    size_t limit = MAX_QUERY_LIMIT;
};
struct EventFilter {
    std::optional<AuditOperation> operation;
    std::optional<RouteStatus> status;
    std::optional<EventSeverity> severity;
    std::optional<UserId> involvedUserId;
    std::optional<JobId> jobId;
    std::optional<uint64_t> sequenceAfter;
    std::optional<Timestamp> observedAtOrAfter;
    std::optional<Timestamp> observedBefore;
    size_t offset = 0;
    size_t limit = 100;
    bool newestFirst = false;
};
template<typename T>
struct QueryPage {
    std::vector<T> items;
    size_t total = 0;
    size_t offset = 0;
    bool HasMore() const
    {
        return offset + items.size() < total;
    }
    std::optional<size_t> NextOffset() const
    {
        if (!HasMore()) {
            return std::nullopt;
        }
        return offset + items.size();
    }
};
struct CleanupSummary {
    size_t expiredOwners = 0;
    size_t expiredEvents = 0;
    size_t remainingOwners = 0;
    size_t remainingEvents = 0;
    size_t TotalExpired() const
    {
        return expiredOwners + expiredEvents;
    }
};
struct UserAuditSummary {
    UserId userId = INVALID_USER_ID;
    size_t ownedJobs = 0;
    size_t observedEvents = 0;
    size_t mismatchEvents = 0;
    size_t missingOwnerEvents = 0;
    Timestamp lastObservedAt = 0;
};
struct ReportOptions {
    bool includeConfig = true;
    bool includeStatistics = true;
    bool includeOwners = true;
    bool includeEvents = true;
    bool includeJobIdentifiers = false;
    bool prettyJson = true;
    size_t ownerLimit = MAX_QUERY_LIMIT;
    size_t eventLimit = MAX_QUERY_LIMIT;
};
class ConfigPolicy {
public:
    static AuditConfig Normalize(const AuditConfig &input)
    {
        AuditConfig output = input;
        output.maxOwners = std::max<size_t>(1, input.maxOwners);
        output.maxEvents = std::max<size_t>(1, input.maxEvents);
        output.maxJobIdLength = std::max<size_t>(1, input.maxJobIdLength);
        output.maxJobIdLength = std::min<size_t>(output.maxJobIdLength, 4096);
        return output;
    }
    static bool IsValid(const AuditConfig &config)
    {
        return config.maxOwners > 0 && config.maxEvents > 0 && config.maxJobIdLength > 0 &&
            config.maxJobIdLength <= 4096;
    }
    static size_t BoundedLimit(size_t requested)
    {
        return std::max<size_t>(1, std::min(requested, MAX_QUERY_LIMIT));
    }
    static ReportOptions Normalize(const ReportOptions &input)
    {
        ReportOptions output = input;
        output.ownerLimit = BoundedLimit(input.ownerLimit);
        output.eventLimit = BoundedLimit(input.eventLimit);
        return output;
    }
};
class JobValidator {
public:
    static ValidationCode Validate(const JobId &jobId, size_t maxLength)
    {
        if (jobId.empty()) {
            return ValidationCode::kEmptyJobId;
        }
        if (jobId.size() > maxLength) {
            return ValidationCode::kJobIdTooLong;
        }
        if (!HasSafeCharacters(jobId)) {
            return ValidationCode::kInvalidJobIdCharacter;
        }
        return ValidationCode::kOk;
    }
    static ValidationCode ValidateOwner(UserId ownerUserId)
    {
        return ownerUserId >= 0 ? ValidationCode::kOk : ValidationCode::kInvalidOwner;
    }
    static ValidationCode ValidateActor(UserId actorUserId)
    {
        return actorUserId >= 0 ? ValidationCode::kOk : ValidationCode::kInvalidActor;
    }
private:
    static bool HasSafeCharacters(const JobId &jobId)
    {
        const auto isUnsafe = [](unsigned char value) {
            return std::iscntrl(value) != 0 || value < 0x20 || value == 0x7F;
        };
        return std::none_of(jobId.begin(), jobId.end(), isUnsafe);
    }
};
class EnumCodec {
public:
    static const char *Name(AuditOperation value)
    {
        switch (value) {
            case AuditOperation::kHistoryAdd:
                return "history_add";
            case AuditOperation::kHistoryDelete:
                return "history_delete";
            case AuditOperation::kOwnerRegister:
                return "owner_register";
            case AuditOperation::kOwnerRemove:
                return "owner_remove";
            case AuditOperation::kOwnerResolve:
                return "owner_resolve";
            case AuditOperation::kMaintenance:
                return "maintenance";
        }
        return "unknown";
    }
    static const char *Name(RouteStatus value)
    {
        switch (value) {
            case RouteStatus::kRoutedToOwner:
                return "routed_to_owner";
            case RouteStatus::kCurrentUserMismatch:
                return "current_user_mismatch";
            case RouteStatus::kSelectedUserMismatch:
                return "selected_user_mismatch";
            case RouteStatus::kOwnerMissing:
                return "owner_missing";
            case RouteStatus::kInvalidRequest:
                return "invalid_request";
            case RouteStatus::kRecordRejected:
                return "record_rejected";
            case RouteStatus::kRecordAccepted:
                return "record_accepted";
            case RouteStatus::kMaintenanceCompleted:
                return "maintenance_completed";
        }
        return "unknown";
    }
    static const char *Name(EventSeverity value)
    {
        switch (value) {
            case EventSeverity::kDebug:
                return "debug";
            case EventSeverity::kInfo:
                return "info";
            case EventSeverity::kWarning:
                return "warning";
            case EventSeverity::kError:
                return "error";
        }
        return "unknown";
    }
    static const char *Name(ChangeKind value)
    {
        switch (value) {
            case ChangeKind::kInserted:
                return "inserted";
            case ChangeKind::kUpdated:
                return "updated";
            case ChangeKind::kUnchanged:
                return "unchanged";
            case ChangeKind::kRejected:
                return "rejected";
        }
        return "unknown";
    }
    static const char *Name(ValidationCode value)
    {
        switch (value) {
            case ValidationCode::kOk:
                return "ok";
            case ValidationCode::kEmptyJobId:
                return "empty_job_id";
            case ValidationCode::kJobIdTooLong:
                return "job_id_too_long";
            case ValidationCode::kInvalidJobIdCharacter:
                return "invalid_job_id_character";
            case ValidationCode::kInvalidOwner:
                return "invalid_owner";
            case ValidationCode::kInvalidActor:
                return "invalid_actor";
            case ValidationCode::kInvalidSelection:
                return "invalid_selection";
            case ValidationCode::kInvalidOperation:
                return "invalid_operation";
            case ValidationCode::kCapacityReached:
                return "capacity_reached";
            case ValidationCode::kRebindDenied:
                return "rebind_denied";
            case ValidationCode::kDuplicateJobId:
                return "duplicate_job_id";
            case ValidationCode::kInvalidConfiguration:
                return "invalid_configuration";
        }
        return "unknown";
    }
};
class StableDigest {
public:
    static uint64_t Hash(const std::string &text)
    {
        uint64_t value = FNV_OFFSET;
        for (const unsigned char byte : text) {
            value ^= byte;
            value *= FNV_PRIME;
        }
        return value;
    }
    static void Combine(uint64_t &seed, uint64_t value)
    {
        for (size_t index = 0; index < sizeof(value); ++index) {
            const unsigned char byte = static_cast<unsigned char>(value & HEX_MASK);
            seed ^= byte;
            seed *= FNV_PRIME;
            value >>= 8U;
        }
    }
    static void Combine(uint64_t &seed, const std::string &value)
    {
        Combine(seed, value.size());
        for (const unsigned char byte : value) {
            seed ^= byte;
            seed *= FNV_PRIME;
        }
    }
    static std::string JobToken(const JobId &jobId)
    {
        return "job-" + Hex(Hash(jobId));
    }
    static std::string Hex(uint64_t value)
    {
        std::ostringstream output;
        output << std::hex << std::setfill('0') << std::setw(16) << value;
        return output.str();
    }
private:
    static constexpr uint64_t FNV_OFFSET = 14695981039346656037ULL;
    static constexpr uint64_t FNV_PRIME = 1099511628211ULL;
};
class OwnerDirectory {
public:
    explicit OwnerDirectory(const AuditConfig &config) : config_(ConfigPolicy::Normalize(config))
    {
    }
    OwnerChange Register(const RegistrationRequest &request)
    {
        const ValidationCode validation = ValidateRegistration(request);
        if (validation != ValidationCode::kOk) {
            return Rejected(validation);
        }
        const auto existing = owners_.find(request.jobId);
        if (existing != owners_.end()) {
            return UpdateExisting(existing, request);
        }
        if (owners_.size() >= config_.maxOwners) {
            return Rejected(ValidationCode::kCapacityReached);
        }
        return InsertNew(request);
    }
    std::optional<OwnerRecord> Find(const JobId &jobId) const
    {
        const auto found = owners_.find(jobId);
        if (found == owners_.end()) {
            return std::nullopt;
        }
        return found->second;
    }
    std::optional<OwnerRecord> Remove(const JobId &jobId)
    {
        const auto found = owners_.find(jobId);
        if (found == owners_.end()) {
            return std::nullopt;
        }
        OwnerRecord removed = found->second;
        owners_.erase(found);
        return removed;
    }
    bool Touch(const JobId &jobId, Timestamp observedAt)
    {
        const auto found = owners_.find(jobId);
        if (found == owners_.end()) {
            return false;
        }
        OwnerRecord &record = found->second;
        record.lastSeenAt = std::max(record.lastSeenAt, observedAt);
        return true;
    }
    QueryPage<OwnerRecord> Query(const OwnerFilter &filter) const
    {
        QueryPage<OwnerRecord> page;
        page.offset = filter.offset;
        for (const auto &[jobId, record] : owners_) {
            (void)jobId;
            CollectMatch(record, filter, page);
        }
        return page;
    }
    std::vector<OwnerRecord> Records() const
    {
        std::vector<OwnerRecord> result;
        result.reserve(owners_.size());
        for (const auto &[jobId, record] : owners_) {
            (void)jobId;
            result.push_back(record);
        }
        return result;
    }
    std::vector<OwnerRecord> PurgeIdle(Timestamp now)
    {
        std::vector<OwnerRecord> removed;
        for (auto it = owners_.begin(); it != owners_.end();) {
            if (it->second.IsIdle(now, config_.ownerIdleTimeoutMs)) {
                removed.push_back(it->second);
                it = owners_.erase(it);
            } else {
                ++it;
            }
        }
        return removed;
    }
    size_t CountByOwner(UserId userId) const
    {
        size_t count = 0;
        for (const auto &[jobId, record] : owners_) {
            (void)jobId;
            if (record.OwnedBy(userId)) {
                ++count;
            }
        }
        return count;
    }
    std::set<UserId> Users() const
    {
        std::set<UserId> users;
        for (const auto &[jobId, record] : owners_) {
            (void)jobId;
            users.insert(record.ownerUserId);
        }
        return users;
    }
    size_t Size() const
    {
        return owners_.size();
    }
    bool Empty() const
    {
        return owners_.empty();
    }
    size_t Capacity() const
    {
        return config_.maxOwners;
    }
    void Clear()
    {
        owners_.clear();
    }
    bool HasConsistentKeys() const
    {
        for (const auto &[jobId, record] : owners_) {
            if (jobId != record.jobId) {
                return false;
            }
        }
        return true;
    }
private:
    using OwnerIterator = std::map<JobId, OwnerRecord>::iterator;
    ValidationCode ValidateRegistration(const RegistrationRequest &request) const
    {
        const ValidationCode jobValidation = JobValidator::Validate(request.jobId, config_.maxJobIdLength);
        if (jobValidation != ValidationCode::kOk) {
            return jobValidation;
        }
        return JobValidator::ValidateOwner(request.ownerUserId);
    }
    OwnerChange Rejected(ValidationCode validation) const
    {
        OwnerChange change;
        change.validation = validation;
        return change;
    }
    OwnerChange UpdateExisting(OwnerIterator existing, const RegistrationRequest &request)
    {
        OwnerRecord &record = existing->second;
        if (record.ownerUserId != request.ownerUserId && !config_.allowOwnerRebind) {
            return Rejected(ValidationCode::kRebindDenied);
        }
        return ApplyExisting(record, request);
    }
    OwnerChange ApplyExisting(OwnerRecord &record, const RegistrationRequest &request) const
    {
        OwnerChange change;
        change.kind = ChangeKind::kUnchanged;
        record.lastSeenAt = std::max(record.lastSeenAt, request.observedAt);
        if (record.ownerUserId != request.ownerUserId) {
            record.ownerUserId = request.ownerUserId;
            record.updatedAt = request.observedAt;
            ++record.revision;
            change.kind = ChangeKind::kUpdated;
        }
        change.record = record;
        return change;
    }
    OwnerChange InsertNew(const RegistrationRequest &request)
    {
        OwnerRecord record;
        record.jobId = request.jobId;
        record.ownerUserId = request.ownerUserId;
        record.registeredAt = request.observedAt;
        record.updatedAt = request.observedAt;
        record.lastSeenAt = request.observedAt;
        owners_.emplace(request.jobId, record);
        OwnerChange change;
        change.kind = ChangeKind::kInserted;
        change.record = record;
        return change;
    }
    static bool Matches(const OwnerRecord &record, const OwnerFilter &filter)
    {
        if (filter.ownerUserId && record.ownerUserId != *filter.ownerUserId) {
            return false;
        }
        if (filter.lastSeenAtOrAfter && record.lastSeenAt < *filter.lastSeenAtOrAfter) {
            return false;
        }
        if (filter.lastSeenBefore && record.lastSeenAt >= *filter.lastSeenBefore) {
            return false;
        }
        if (filter.minimumRevision && record.revision < *filter.minimumRevision) {
            return false;
        }
        return HasPrefix(record.jobId, filter.jobIdPrefix);
    }
    static bool HasPrefix(const std::string &value, const std::string &prefix)
    {
        return value.size() >= prefix.size() && value.compare(0, prefix.size(), prefix) == 0;
    }
    static void CollectMatch(const OwnerRecord &record, const OwnerFilter &filter,
        QueryPage<OwnerRecord> &page)
    {
        if (!Matches(record, filter)) {
            return;
        }
        const size_t index = page.total++;
        const size_t limit = ConfigPolicy::BoundedLimit(filter.limit);
        if (index >= page.offset && page.items.size() < limit) {
            page.items.push_back(record);
        }
    }
    AuditConfig config_;
    std::map<JobId, OwnerRecord> owners_;
};
class EventBuffer {
public:
    explicit EventBuffer(const AuditConfig &config) : config_(ConfigPolicy::Normalize(config))
    {
    }
    AuditEvent Append(const EventDraft &draft)
    {
        AuditEvent event;
        static_cast<EventDraft &>(event) = draft;
        event.sequence = nextSequence_++;
        events_.push_back(event);
        TrimCapacity();
        ++appended_;
        return event;
    }
    QueryPage<AuditEvent> Query(const EventFilter &filter) const
    {
        QueryPage<AuditEvent> page;
        page.offset = filter.offset;
        if (filter.newestFirst) {
            QueryReverse(filter, page);
        } else {
            QueryForward(filter, page);
        }
        return page;
    }
    std::vector<AuditEvent> Events() const
    {
        return std::vector<AuditEvent>(events_.begin(), events_.end());
    }
    size_t Expire(Timestamp now)
    {
        if (config_.eventRetentionMs == 0) {
            return 0;
        }
        const auto expired = [now, this](const AuditEvent &event) {
            return now >= event.observedAt && now - event.observedAt >= config_.eventRetentionMs;
        };
        const size_t before = events_.size();
        events_.erase(std::remove_if(events_.begin(), events_.end(), expired), events_.end());
        const size_t count = before - events_.size();
        expired_ += count;
        return count;
    }
    size_t Size() const
    {
        return events_.size();
    }
    size_t Capacity() const
    {
        return config_.maxEvents;
    }
    size_t Dropped() const
    {
        return dropped_;
    }
    size_t Expired() const
    {
        return expired_;
    }
    size_t Appended() const
    {
        return appended_;
    }
    uint64_t NextSequence() const
    {
        return nextSequence_;
    }
    std::optional<AuditEvent> Latest() const
    {
        if (events_.empty()) {
            return std::nullopt;
        }
        return events_.back();
    }
    void Clear()
    {
        events_.clear();
    }
    void Reset()
    {
        events_.clear();
        nextSequence_ = 1;
        dropped_ = 0;
        expired_ = 0;
        appended_ = 0;
    }
    bool HasMonotonicSequence() const
    {
        uint64_t previous = 0;
        for (const AuditEvent &event : events_) {
            if (event.sequence <= previous) {
                return false;
            }
            previous = event.sequence;
        }
        return true;
    }
private:
    void TrimCapacity()
    {
        while (events_.size() > config_.maxEvents) {
            events_.pop_front();
            ++dropped_;
        }
    }
    void QueryForward(const EventFilter &filter, QueryPage<AuditEvent> &page) const
    {
        for (const AuditEvent &event : events_) {
            CollectMatch(event, filter, page);
        }
    }
    void QueryReverse(const EventFilter &filter, QueryPage<AuditEvent> &page) const
    {
        for (auto it = events_.rbegin(); it != events_.rend(); ++it) {
            CollectMatch(*it, filter, page);
        }
    }
    static bool Matches(const AuditEvent &event, const EventFilter &filter)
    {
        if (!MatchesCategory(event, filter) || !MatchesIdentity(event, filter)) {
            return false;
        }
        return MatchesRange(event, filter);
    }
    static bool MatchesCategory(const AuditEvent &event, const EventFilter &filter)
    {
        if (filter.operation && event.operation != *filter.operation) {
            return false;
        }
        if (filter.status && event.status != *filter.status) {
            return false;
        }
        return !filter.severity || event.severity == *filter.severity;
    }
    static bool MatchesIdentity(const AuditEvent &event, const EventFilter &filter)
    {
        if (filter.involvedUserId && !event.Involves(*filter.involvedUserId)) {
            return false;
        }
        if (filter.jobId && event.jobId != *filter.jobId) {
            return false;
        }
        return !filter.sequenceAfter || event.sequence > *filter.sequenceAfter;
    }
    static bool MatchesRange(const AuditEvent &event, const EventFilter &filter)
    {
        if (filter.observedAtOrAfter && event.observedAt < *filter.observedAtOrAfter) {
            return false;
        }
        return !filter.observedBefore || event.observedAt < *filter.observedBefore;
    }
    static void CollectMatch(const AuditEvent &event, const EventFilter &filter,
        QueryPage<AuditEvent> &page)
    {
        if (!Matches(event, filter)) {
            return;
        }
        const size_t index = page.total++;
        const size_t limit = ConfigPolicy::BoundedLimit(filter.limit);
        if (index >= page.offset && page.items.size() < limit) {
            page.items.push_back(event);
        }
    }
    AuditConfig config_;
    std::deque<AuditEvent> events_;
    uint64_t nextSequence_ = 1;
    size_t dropped_ = 0;
    size_t expired_ = 0;
    size_t appended_ = 0;
};
class AuditStatistics {
public:
    void Observe(const AuditEvent &event)
    {
        ++operationCounts_[event.operation];
        ++statusCounts_[event.status];
        ++severityCounts_[event.severity];
        ++totalEvents_;
        if (event.explicitSelection) {
            ++explicitSelections_;
        }
        if (event.status == RouteStatus::kCurrentUserMismatch) {
            ++currentUserMismatches_;
        }
        if (event.status == RouteStatus::kSelectedUserMismatch) {
            ++selectedUserMismatches_;
        }
        if (event.status == RouteStatus::kOwnerMissing) {
            ++missingOwners_;
        }
    }
    void ObserveRegistration(const OwnerChange &change)
    {
        if (change.kind == ChangeKind::kInserted) {
            ++registrations_;
        } else if (change.kind == ChangeKind::kUpdated) {
            ++rebindings_;
        } else if (change.kind == ChangeKind::kRejected) {
            ++rejectedRegistrations_;
        }
    }
    void ObserveRemoval(bool removed)
    {
        if (removed) {
            ++removals_;
        } else {
            ++missingRemovals_;
        }
    }
    void ObserveExpiration(const CleanupSummary &summary)
    {
        expiredOwners_ += summary.expiredOwners;
        expiredEvents_ += summary.expiredEvents;
    }
    size_t Count(AuditOperation operation) const
    {
        return CountIn(operationCounts_, operation);
    }
    size_t Count(RouteStatus status) const
    {
        return CountIn(statusCounts_, status);
    }
    size_t Count(EventSeverity severity) const
    {
        return CountIn(severityCounts_, severity);
    }
    size_t TotalEvents() const
    {
        return totalEvents_;
    }
    size_t Registrations() const
    {
        return registrations_;
    }
    size_t Rebindings() const
    {
        return rebindings_;
    }
    size_t RejectedRegistrations() const
    {
        return rejectedRegistrations_;
    }
    size_t Removals() const
    {
        return removals_;
    }
    size_t MissingRemovals() const
    {
        return missingRemovals_;
    }
    size_t CurrentUserMismatches() const
    {
        return currentUserMismatches_;
    }
    size_t SelectedUserMismatches() const
    {
        return selectedUserMismatches_;
    }
    size_t MissingOwners() const
    {
        return missingOwners_;
    }
    size_t ExpiredOwners() const
    {
        return expiredOwners_;
    }
    size_t ExpiredEvents() const
    {
        return expiredEvents_;
    }
    size_t ExplicitSelections() const
    {
        return explicitSelections_;
    }
    size_t TotalMismatches() const
    {
        return currentUserMismatches_ + selectedUserMismatches_;
    }
    void Reset()
    {
        *this = AuditStatistics();
    }
private:
    template<typename Key>
    static size_t CountIn(const std::map<Key, size_t> &counts, Key key)
    {
        const auto found = counts.find(key);
        return found == counts.end() ? 0 : found->second;
    }
    std::map<AuditOperation, size_t> operationCounts_;
    std::map<RouteStatus, size_t> statusCounts_;
    std::map<EventSeverity, size_t> severityCounts_;
    size_t totalEvents_ = 0;
    size_t registrations_ = 0;
    size_t rebindings_ = 0;
    size_t rejectedRegistrations_ = 0;
    size_t removals_ = 0;
    size_t missingRemovals_ = 0;
    size_t currentUserMismatches_ = 0;
    size_t selectedUserMismatches_ = 0;
    size_t missingOwners_ = 0;
    size_t expiredOwners_ = 0;
    size_t expiredEvents_ = 0;
    size_t explicitSelections_ = 0;
};
class RoutePolicy {
public:
    explicit RoutePolicy(size_t maxJobIdLength = DEFAULT_JOB_ID_LENGTH) : maxJobIdLength_(maxJobIdLength)
    {
    }
    RouteEvaluation Evaluate(const RouteRequest &request, const std::optional<OwnerRecord> &owner) const
    {
        RouteEvaluation evaluation;
        evaluation.validation = ValidateRoute(request);
        if (evaluation.validation != ValidationCode::kOk) {
            return evaluation;
        }
        if (!owner) {
            evaluation.status = RouteStatus::kOwnerMissing;
            return evaluation;
        }
        return EvaluateOwner(request, *owner);
    }
    RouteEvaluation EvaluateResolution(const RouteRequest &request,
        const std::optional<OwnerRecord> &owner) const
    {
        RouteEvaluation evaluation;
        evaluation.validation = JobValidator::Validate(request.jobId, maxJobIdLength_);
        if (evaluation.validation == ValidationCode::kOk) {
            evaluation.validation = JobValidator::ValidateActor(request.currentUserId);
        }
        if (evaluation.validation != ValidationCode::kOk) {
            return evaluation;
        }
        if (!owner) {
            evaluation.status = RouteStatus::kOwnerMissing;
            return evaluation;
        }
        return EvaluateOwner(request, *owner);
    }
    EventSeverity SeverityFor(RouteStatus status) const
    {
        switch (status) {
            case RouteStatus::kInvalidRequest:
            case RouteStatus::kSelectedUserMismatch:
            case RouteStatus::kRecordRejected:
                return EventSeverity::kError;
            case RouteStatus::kOwnerMissing:
            case RouteStatus::kCurrentUserMismatch:
                return EventSeverity::kWarning;
            case RouteStatus::kRoutedToOwner:
            case RouteStatus::kRecordAccepted:
                return EventSeverity::kInfo;
            case RouteStatus::kMaintenanceCompleted:
                return EventSeverity::kDebug;
        }
        return EventSeverity::kDebug;
    }
    std::string Explain(const RouteEvaluation &evaluation) const
    {
        switch (evaluation.status) {
            case RouteStatus::kRoutedToOwner:
                return "history operation uses the job owner's user data";
            case RouteStatus::kCurrentUserMismatch:
                return "current user differs; job owner remains the route target";
            case RouteStatus::kSelectedUserMismatch:
                return "selected user differs from the recorded job owner";
            case RouteStatus::kOwnerMissing:
                return "no owner is recorded for the job";
            case RouteStatus::kInvalidRequest:
                return "route request failed validation";
            default:
                return "route evaluation is not a history route result";
        }
    }
private:
    ValidationCode ValidateRoute(const RouteRequest &request) const
    {
        const ValidationCode jobValidation = JobValidator::Validate(request.jobId, maxJobIdLength_);
        if (jobValidation != ValidationCode::kOk) {
            return jobValidation;
        }
        if (request.operation != AuditOperation::kHistoryAdd &&
            request.operation != AuditOperation::kHistoryDelete) {
            return ValidationCode::kInvalidOperation;
        }
        if (request.currentUserId < 0) {
            return ValidationCode::kInvalidActor;
        }
        if (request.selectedUserId < INVALID_USER_ID) {
            return ValidationCode::kInvalidSelection;
        }
        return ValidationCode::kOk;
    }
    RouteEvaluation EvaluateOwner(const RouteRequest &request, const OwnerRecord &owner) const
    {
        RouteEvaluation evaluation;
        evaluation.ownerFound = true;
        evaluation.ownerUserId = owner.ownerUserId;
        evaluation.currentMatchesOwner = request.currentUserId == owner.ownerUserId;
        evaluation.effectiveUserId = request.HasExplicitSelection() ?
            request.selectedUserId : owner.ownerUserId;
        evaluation.selectionMatchesOwner = evaluation.effectiveUserId == owner.ownerUserId;
        evaluation.status = SelectStatus(evaluation);
        return evaluation;
    }
    RouteStatus SelectStatus(const RouteEvaluation &evaluation) const
    {
        if (!evaluation.selectionMatchesOwner) {
            return RouteStatus::kSelectedUserMismatch;
        }
        if (!evaluation.currentMatchesOwner) {
            return RouteStatus::kCurrentUserMismatch;
        }
        return RouteStatus::kRoutedToOwner;
    }
    size_t maxJobIdLength_;
};
struct AuditSnapshot {
    Timestamp createdAt = 0;
    AuditConfig config;
    std::vector<OwnerRecord> owners;
    std::vector<AuditEvent> events;
    AuditStatistics statistics;
    size_t droppedEvents = 0;
    size_t expiredBufferedEvents = 0;
    uint64_t nextSequence = 1;
    uint64_t integrityDigest = 0;
};
struct SnapshotInput {
    Timestamp createdAt;
    const AuditConfig &config;
    const OwnerDirectory &directory;
    const EventBuffer &buffer;
    const AuditStatistics &statistics;
};
class SnapshotBuilder {
public:
    AuditSnapshot Build(const SnapshotInput &input) const
    {
        AuditSnapshot snapshot;
        snapshot.createdAt = input.createdAt;
        snapshot.config = input.config;
        snapshot.owners = input.directory.Records();
        snapshot.events = input.buffer.Events();
        snapshot.statistics = input.statistics;
        snapshot.droppedEvents = input.buffer.Dropped();
        snapshot.expiredBufferedEvents = input.buffer.Expired();
        snapshot.nextSequence = input.buffer.NextSequence();
        snapshot.integrityDigest = Digest(snapshot);
        return snapshot;
    }
    uint64_t Digest(const AuditSnapshot &snapshot) const
    {
        uint64_t seed = StableDigest::Hash("print-history-owner-audit-v1");
        StableDigest::Combine(seed, snapshot.createdAt);
        StableDigest::Combine(seed, snapshot.owners.size());
        StableDigest::Combine(seed, snapshot.events.size());
        StableDigest::Combine(seed, snapshot.droppedEvents);
        StableDigest::Combine(seed, snapshot.nextSequence);
        for (const OwnerRecord &owner : snapshot.owners) {
            CombineOwner(seed, owner);
        }
        for (const AuditEvent &event : snapshot.events) {
            CombineEvent(seed, event);
        }
        return seed;
    }
private:
    void CombineOwner(uint64_t &seed, const OwnerRecord &owner) const
    {
        StableDigest::Combine(seed, owner.jobId);
        StableDigest::Combine(seed, static_cast<uint64_t>(owner.ownerUserId));
        StableDigest::Combine(seed, owner.registeredAt);
        StableDigest::Combine(seed, owner.updatedAt);
        StableDigest::Combine(seed, owner.lastSeenAt);
        StableDigest::Combine(seed, owner.revision);
    }
    void CombineEvent(uint64_t &seed, const AuditEvent &event) const
    {
        StableDigest::Combine(seed, event.sequence);
        StableDigest::Combine(seed, static_cast<uint64_t>(event.operation));
        StableDigest::Combine(seed, static_cast<uint64_t>(event.status));
        StableDigest::Combine(seed, event.jobId);
        StableDigest::Combine(seed, static_cast<uint64_t>(event.ownerUserId));
        StableDigest::Combine(seed, static_cast<uint64_t>(event.currentUserId));
        StableDigest::Combine(seed, static_cast<uint64_t>(event.selectedUserId));
        StableDigest::Combine(seed, static_cast<uint64_t>(event.explicitSelection));
        StableDigest::Combine(seed, event.observedAt);
        StableDigest::Combine(seed, event.detailCode);
    }
};
class JsonWriter {
public:
    JsonWriter(std::ostream &output, bool pretty) : output_(output), pretty_(pretty)
    {
    }
    void BeginObject()
    {
        PrepareValue();
        output_ << '{';
        frames_.push_back({true, true});
    }
    void EndObject()
    {
        const bool empty = frames_.empty() || frames_.back().first;
        if (!frames_.empty()) {
            frames_.pop_back();
        }
        if (pretty_ && !empty) {
            NewLine();
        }
        output_ << '}';
    }
    void BeginArray()
    {
        PrepareValue();
        output_ << '[';
        frames_.push_back({false, true});
    }
    void EndArray()
    {
        const bool empty = frames_.empty() || frames_.back().first;
        if (!frames_.empty()) {
            frames_.pop_back();
        }
        if (pretty_ && !empty) {
            NewLine();
        }
        output_ << ']';
    }
    void Key(const std::string &key)
    {
        if (frames_.empty() || !frames_.back().object) {
            return;
        }
        Separate(frames_.back());
        WriteEscaped(key);
        output_ << (pretty_ ? ": " : ":");
        pendingKey_ = true;
    }
    void Value(const std::string &value)
    {
        PrepareValue();
        WriteEscaped(value);
    }
    void Value(const char *value)
    {
        Value(std::string(value == nullptr ? "" : value));
    }
    void Value(bool value)
    {
        PrepareValue();
        output_ << (value ? "true" : "false");
    }
    void Value(uint64_t value)
    {
        PrepareValue();
        output_ << value;
    }
    void Value(int64_t value)
    {
        PrepareValue();
        output_ << value;
    }
    void Value(int32_t value)
    {
        Value(static_cast<int64_t>(value));
    }
    void Member(const std::string &key, const std::string &value)
    {
        Key(key);
        Value(value);
    }
    void Member(const std::string &key, const char *value)
    {
        Key(key);
        Value(value);
    }
    void Member(const std::string &key, bool value)
    {
        Key(key);
        Value(value);
    }
    void Member(const std::string &key, uint64_t value)
    {
        Key(key);
        Value(value);
    }
    void Member(const std::string &key, int32_t value)
    {
        Key(key);
        Value(value);
    }
    void ObjectMember(const std::string &key)
    {
        Key(key);
        BeginObject();
    }
    void ArrayMember(const std::string &key)
    {
        Key(key);
        BeginArray();
    }
private:
    struct Frame {
        bool object;
        bool first;
    };
    void PrepareValue()
    {
        if (pendingKey_) {
            pendingKey_ = false;
            return;
        }
        if (!frames_.empty() && !frames_.back().object) {
            Separate(frames_.back());
        }
    }
    void Separate(Frame &frame)
    {
        if (!frame.first) {
            output_ << ',';
        }
        frame.first = false;
        if (pretty_) {
            NewLine();
        }
    }
    void NewLine()
    {
        output_ << '\n';
        for (size_t index = 0; index < frames_.size(); ++index) {
            output_ << "  ";
        }
    }
    void WriteEscaped(const std::string &value)
    {
        output_ << '"';
        for (const unsigned char byte : value) {
            WriteEscapedByte(byte);
        }
        output_ << '"';
    }
    void WriteEscapedByte(unsigned char byte)
    {
        switch (byte) {
            case '"':
                output_ << "\\\"";
                return;
            case '\\':
                output_ << "\\\\";
                return;
            case '\b':
                output_ << "\\b";
                return;
            case '\f':
                output_ << "\\f";
                return;
            case '\n':
                output_ << "\\n";
                return;
            case '\r':
                output_ << "\\r";
                return;
            case '\t':
                output_ << "\\t";
                return;
            default:
                WriteOrdinaryByte(byte);
        }
    }
    void WriteOrdinaryByte(unsigned char byte)
    {
        if (byte >= 0x20) {
            output_ << static_cast<char>(byte);
            return;
        }
        output_ << "\\u00" << std::hex << std::setw(2) << std::setfill('0') <<
            static_cast<unsigned int>(byte) << std::dec;
    }
    std::ostream &output_;
    bool pretty_;
    bool pendingKey_ = false;
    std::vector<Frame> frames_;
};
class SummaryBuilder {
public:
    std::vector<UserAuditSummary> Build(const AuditSnapshot &snapshot) const
    {
        std::map<UserId, UserAuditSummary> summaries;
        for (const OwnerRecord &owner : snapshot.owners) {
            UserAuditSummary &summary = summaries[owner.ownerUserId];
            summary.userId = owner.ownerUserId;
            ++summary.ownedJobs;
            summary.lastObservedAt = std::max(summary.lastObservedAt, owner.lastSeenAt);
        }
        for (const AuditEvent &event : snapshot.events) {
            ObserveEvent(event, summaries);
        }
        return Flatten(summaries);
    }
private:
    void ObserveEvent(AuditEvent event, std::map<UserId, UserAuditSummary> &summaries) const
    {
        std::set<UserId> users = {event.ownerUserId, event.currentUserId, event.selectedUserId};
        users.erase(INVALID_USER_ID);
        for (const UserId userId : users) {
            UserAuditSummary &summary = summaries[userId];
            summary.userId = userId;
            ++summary.observedEvents;
            summary.lastObservedAt = std::max(summary.lastObservedAt, event.observedAt);
            ObserveStatus(event.status, summary);
        }
    }
    void ObserveStatus(RouteStatus status, UserAuditSummary &summary) const
    {
        if (status == RouteStatus::kCurrentUserMismatch || status == RouteStatus::kSelectedUserMismatch) {
            ++summary.mismatchEvents;
        }
        if (status == RouteStatus::kOwnerMissing) {
            ++summary.missingOwnerEvents;
        }
    }
    std::vector<UserAuditSummary> Flatten(const std::map<UserId, UserAuditSummary> &summaries) const
    {
        std::vector<UserAuditSummary> result;
        result.reserve(summaries.size());
        for (const auto &[userId, summary] : summaries) {
            (void)userId;
            result.push_back(summary);
        }
        return result;
    }
};
class SnapshotValidator {
public:
    std::vector<std::string> Validate(const AuditSnapshot &snapshot) const
    {
        std::vector<std::string> issues;
        ValidateConfig(snapshot.config, issues);
        ValidateOwners(snapshot, issues);
        ValidateEvents(snapshot.events, issues);
        SnapshotBuilder builder;
        if (snapshot.integrityDigest != builder.Digest(snapshot)) {
            issues.emplace_back("integrity_digest_mismatch");
        }
        return issues;
    }
private:
    void ValidateConfig(const AuditConfig &config, std::vector<std::string> &issues) const
    {
        if (!ConfigPolicy::IsValid(config)) {
            issues.emplace_back("invalid_configuration");
        }
    }
    void ValidateOwners(const AuditSnapshot &snapshot, std::vector<std::string> &issues) const
    {
        std::set<JobId> jobIds;
        for (const OwnerRecord &owner : snapshot.owners) {
            ValidateOwner(owner, snapshot.config, issues);
            if (!jobIds.insert(owner.jobId).second) {
                issues.emplace_back("duplicate_owner_job_id");
            }
        }
        if (snapshot.owners.size() > snapshot.config.maxOwners) {
            issues.emplace_back("owner_capacity_exceeded");
        }
    }
    void ValidateOwner(const OwnerRecord &owner, const AuditConfig &config,
        std::vector<std::string> &issues) const
    {
        if (JobValidator::Validate(owner.jobId, config.maxJobIdLength) != ValidationCode::kOk) {
            issues.emplace_back("invalid_owner_job_id");
        }
        if (owner.ownerUserId < 0) {
            issues.emplace_back("invalid_owner_user_id");
        }
        if (owner.revision == 0 || owner.updatedAt < owner.registeredAt) {
            issues.emplace_back("invalid_owner_revision_or_time");
        }
    }
    void ValidateEvents(const std::vector<AuditEvent> &events, std::vector<std::string> &issues) const
    {
        uint64_t previous = 0;
        for (const AuditEvent &event : events) {
            if (event.sequence == 0 || event.sequence <= previous) {
                issues.emplace_back("non_monotonic_event_sequence");
            }
            previous = event.sequence;
            if (event.detailCode.empty()) {
                issues.emplace_back("empty_event_detail_code");
            }
        }
    }
};
struct AuditDifference {
    size_t addedOwners = 0;
    size_t removedOwners = 0;
    size_t reboundOwners = 0;
    size_t touchedOwners = 0;
    size_t additionalEvents = 0;
    size_t additionalMismatches = 0;
    bool HasOwnerChanges() const
    {
        return addedOwners + removedOwners + reboundOwners + touchedOwners > 0;
    }
};
class SnapshotDiffer {
public:
    AuditDifference Compare(const AuditSnapshot &before, const AuditSnapshot &after) const
    {
        AuditDifference difference;
        const auto beforeOwners = IndexOwners(before);
        const auto afterOwners = IndexOwners(after);
        CountRemoved(beforeOwners, afterOwners, difference);
        CountAddedAndChanged(beforeOwners, afterOwners, difference);
        difference.additionalEvents = SaturatingDelta(
            before.statistics.TotalEvents(), after.statistics.TotalEvents());
        difference.additionalMismatches = SaturatingDelta(
            before.statistics.TotalMismatches(), after.statistics.TotalMismatches());
        return difference;
    }
private:
    std::map<JobId, OwnerRecord> IndexOwners(const AuditSnapshot &snapshot) const
    {
        std::map<JobId, OwnerRecord> indexed;
        for (const OwnerRecord &owner : snapshot.owners) {
            indexed.emplace(owner.jobId, owner);
        }
        return indexed;
    }
    void CountRemoved(const std::map<JobId, OwnerRecord> &before,
        const std::map<JobId, OwnerRecord> &after, AuditDifference &difference) const
    {
        for (const auto &[jobId, owner] : before) {
            (void)owner;
            if (after.find(jobId) == after.end()) {
                ++difference.removedOwners;
            }
        }
    }
    void CountAddedAndChanged(const std::map<JobId, OwnerRecord> &before,
        const std::map<JobId, OwnerRecord> &after, AuditDifference &difference) const
    {
        for (const auto &[jobId, owner] : after) {
            const auto previous = before.find(jobId);
            if (previous == before.end()) {
                ++difference.addedOwners;
            } else {
                CountChanged(previous->second, owner, difference);
            }
        }
    }
    void CountChanged(const OwnerRecord &before, const OwnerRecord &after, AuditDifference &difference) const
    {
        if (before.ownerUserId != after.ownerUserId) {
            ++difference.reboundOwners;
        } else if (before.lastSeenAt != after.lastSeenAt || before.revision != after.revision) {
            ++difference.touchedOwners;
        }
    }
    size_t SaturatingDelta(size_t before, size_t after) const
    {
        return after >= before ? after - before : 0;
    }
};
class TextReportBuilder {
public:
    std::string Build(const AuditSnapshot &snapshot, const ReportOptions &options) const
    {
        const ReportOptions normalized = ConfigPolicy::Normalize(options);
        std::ostringstream output;
        WriteHeader(snapshot, output);
        if (normalized.includeConfig) {
            WriteConfig(snapshot.config, output);
        }
        if (normalized.includeStatistics) {
            WriteStatistics(snapshot, output);
        }
        if (normalized.includeOwners) {
            WriteOwners(snapshot, normalized, output);
        }
        if (normalized.includeEvents) {
            WriteEvents(snapshot, normalized, output);
        }
        return output.str();
    }
private:
    void WriteHeader(const AuditSnapshot &snapshot, std::ostream &output) const
    {
        output << "Print history owner audit\n";
        output << "schema: 1\n";
        output << "created_at_ms: " << snapshot.createdAt << '\n';
        output << "integrity: " << StableDigest::Hex(snapshot.integrityDigest) << '\n';
        output << "privacy: job identifiers are tokenized unless explicitly enabled\n";
    }
    void WriteConfig(const AuditConfig &config, std::ostream &output) const
    {
        output << "\n[configuration]\n";
        output << "max_owners: " << config.maxOwners << '\n';
        output << "max_events: " << config.maxEvents << '\n';
        output << "max_job_id_length: " << config.maxJobIdLength << '\n';
        output << "owner_idle_timeout_ms: " << config.ownerIdleTimeoutMs << '\n';
        output << "event_retention_ms: " << config.eventRetentionMs << '\n';
        output << "allow_owner_rebind: " << std::boolalpha << config.allowOwnerRebind << '\n';
    }
    void WriteStatistics(const AuditSnapshot &snapshot, std::ostream &output) const
    {
        const AuditStatistics &stats = snapshot.statistics;
        output << "\n[statistics]\n";
        output << "owners: " << snapshot.owners.size() << '\n';
        output << "buffered_events: " << snapshot.events.size() << '\n';
        output << "total_events: " << stats.TotalEvents() << '\n';
        output << "dropped_events: " << snapshot.droppedEvents << '\n';
        output << "current_user_mismatches: " << stats.CurrentUserMismatches() << '\n';
        output << "selected_user_mismatches: " << stats.SelectedUserMismatches() << '\n';
        output << "missing_owners: " << stats.MissingOwners() << '\n';
        output << "registrations: " << stats.Registrations() << '\n';
        output << "rejected_registrations: " << stats.RejectedRegistrations() << '\n';
        output << "removals: " << stats.Removals() << '\n';
    }
    void WriteOwners(const AuditSnapshot &snapshot, const ReportOptions &options,
        std::ostream &output) const
    {
        output << "\n[owners]\n";
        const size_t count = std::min(options.ownerLimit, snapshot.owners.size());
        for (size_t index = 0; index < count; ++index) {
            WriteOwner(snapshot.owners[index], options, output);
        }
        if (count < snapshot.owners.size()) {
            output << "truncated_owners: " << snapshot.owners.size() - count << '\n';
        }
    }
    void WriteOwner(const OwnerRecord &owner, const ReportOptions &options, std::ostream &output) const
    {
        output << "job: " << JobLabel(owner.jobId, options) << '\n';
        output << "  owner_user_id: " << owner.ownerUserId << '\n';
        output << "  registered_at_ms: " << owner.registeredAt << '\n';
        output << "  last_seen_at_ms: " << owner.lastSeenAt << '\n';
        output << "  revision: " << owner.revision << '\n';
    }
    void WriteEvents(const AuditSnapshot &snapshot, const ReportOptions &options,
        std::ostream &output) const
    {
        output << "\n[events]\n";
        const size_t count = std::min(options.eventLimit, snapshot.events.size());
        const size_t start = snapshot.events.size() - count;
        for (size_t index = start; index < snapshot.events.size(); ++index) {
            WriteEvent(snapshot.events[index], options, output);
        }
        if (start > 0) {
            output << "omitted_older_events: " << start << '\n';
        }
    }
    void WriteEvent(const AuditEvent &event, const ReportOptions &options, std::ostream &output) const
    {
        output << "sequence: " << event.sequence << '\n';
        output << "  operation: " << EnumCodec::Name(event.operation) << '\n';
        output << "  status: " << EnumCodec::Name(event.status) << '\n';
        output << "  severity: " << EnumCodec::Name(event.severity) << '\n';
        output << "  job: " << JobLabel(event.jobId, options) << '\n';
        output << "  owner_user_id: " << event.ownerUserId << '\n';
        output << "  current_user_id: " << event.currentUserId << '\n';
        output << "  selected_user_id: " << event.selectedUserId << '\n';
        output << "  explicit_selection: " << event.explicitSelection << '\n';
        output << "  observed_at_ms: " << event.observedAt << '\n';
        output << "  detail: " << event.detailCode << '\n';
    }
    std::string JobLabel(const JobId &jobId, const ReportOptions &options) const
    {
        if (jobId.empty()) {
            return "none";
        }
        return options.includeJobIdentifiers ? jobId : StableDigest::JobToken(jobId);
    }
};
class JsonReportBuilder {
public:
    std::string Build(const AuditSnapshot &snapshot, const ReportOptions &options) const
    {
        const ReportOptions normalized = ConfigPolicy::Normalize(options);
        std::ostringstream output;
        JsonWriter writer(output, normalized.prettyJson);
        writer.BeginObject();
        WriteHeader(snapshot, writer);
        if (normalized.includeConfig) {
            WriteConfig(snapshot.config, writer);
        }
        if (normalized.includeStatistics) {
            WriteStatistics(snapshot, writer);
        }
        WriteOptionalCollections(snapshot, normalized, writer);
        writer.EndObject();
        return output.str();
    }
private:
    void WriteHeader(const AuditSnapshot &snapshot, JsonWriter &writer) const
    {
        writer.Member("schema", "print_history_owner_audit_v1");
        writer.Member("createdAtMs", snapshot.createdAt);
        writer.Member("integrity", StableDigest::Hex(snapshot.integrityDigest));
        writer.Member("nextSequence", snapshot.nextSequence);
    }
    void WriteConfig(const AuditConfig &config, JsonWriter &writer) const
    {
        writer.ObjectMember("configuration");
        writer.Member("maxOwners", config.maxOwners);
        writer.Member("maxEvents", config.maxEvents);
        writer.Member("maxJobIdLength", config.maxJobIdLength);
        writer.Member("ownerIdleTimeoutMs", config.ownerIdleTimeoutMs);
        writer.Member("eventRetentionMs", config.eventRetentionMs);
        writer.Member("allowOwnerRebind", config.allowOwnerRebind);
        writer.Member("retainRejectedEvents", config.retainRejectedEvents);
        writer.EndObject();
    }
    void WriteStatistics(const AuditSnapshot &snapshot, JsonWriter &writer) const
    {
        const AuditStatistics &stats = snapshot.statistics;
        writer.ObjectMember("statistics");
        writer.Member("ownerCount", snapshot.owners.size());
        writer.Member("bufferedEventCount", snapshot.events.size());
        writer.Member("totalEventCount", stats.TotalEvents());
        writer.Member("droppedEventCount", snapshot.droppedEvents);
        writer.Member("expiredBufferedEventCount", snapshot.expiredBufferedEvents);
        writer.Member("registrationCount", stats.Registrations());
        writer.Member("rebindCount", stats.Rebindings());
        writer.Member("rejectedRegistrationCount", stats.RejectedRegistrations());
        writer.Member("removalCount", stats.Removals());
        writer.Member("currentUserMismatchCount", stats.CurrentUserMismatches());
        writer.Member("selectedUserMismatchCount", stats.SelectedUserMismatches());
        writer.Member("missingOwnerCount", stats.MissingOwners());
        writer.EndObject();
    }
    void WriteOptionalCollections(const AuditSnapshot &snapshot, const ReportOptions &options,
        JsonWriter &writer) const
    {
        if (options.includeOwners) {
            WriteOwners(snapshot, options, writer);
        }
        if (options.includeEvents) {
            WriteEvents(snapshot, options, writer);
        }
        if (options.includeStatistics) {
            WriteUserSummaries(snapshot, writer);
        }
    }
    void WriteOwners(const AuditSnapshot &snapshot, const ReportOptions &options,
        JsonWriter &writer) const
    {
        writer.ArrayMember("owners");
        const size_t count = std::min(options.ownerLimit, snapshot.owners.size());
        for (size_t index = 0; index < count; ++index) {
            WriteOwner(snapshot.owners[index], options, writer);
        }
        writer.EndArray();
        writer.Member("ownersTruncated", snapshot.owners.size() - count);
    }
    void WriteOwner(const OwnerRecord &owner, const ReportOptions &options, JsonWriter &writer) const
    {
        writer.BeginObject();
        WriteJobIdentity(owner.jobId, options, writer);
        writer.Member("ownerUserId", owner.ownerUserId);
        writer.Member("registeredAtMs", owner.registeredAt);
        writer.Member("updatedAtMs", owner.updatedAt);
        writer.Member("lastSeenAtMs", owner.lastSeenAt);
        writer.Member("revision", owner.revision);
        writer.EndObject();
    }
    void WriteEvents(const AuditSnapshot &snapshot, const ReportOptions &options,
        JsonWriter &writer) const
    {
        writer.ArrayMember("events");
        const size_t count = std::min(options.eventLimit, snapshot.events.size());
        const size_t start = snapshot.events.size() - count;
        for (size_t index = start; index < snapshot.events.size(); ++index) {
            WriteEvent(snapshot.events[index], options, writer);
        }
        writer.EndArray();
        writer.Member("olderEventsOmitted", start);
    }
    void WriteEvent(const AuditEvent &event, const ReportOptions &options, JsonWriter &writer) const
    {
        writer.BeginObject();
        writer.Member("sequence", event.sequence);
        writer.Member("operation", EnumCodec::Name(event.operation));
        writer.Member("status", EnumCodec::Name(event.status));
        writer.Member("severity", EnumCodec::Name(event.severity));
        WriteJobIdentity(event.jobId, options, writer);
        writer.Member("ownerUserId", event.ownerUserId);
        writer.Member("currentUserId", event.currentUserId);
        writer.Member("selectedUserId", event.selectedUserId);
        writer.Member("explicitSelection", event.explicitSelection);
        writer.Member("observedAtMs", event.observedAt);
        writer.Member("detailCode", event.detailCode);
        writer.EndObject();
    }
    void WriteJobIdentity(const JobId &jobId, const ReportOptions &options, JsonWriter &writer) const
    {
        if (!jobId.empty()) {
            writer.Member("jobToken", StableDigest::JobToken(jobId));
        }
        if (options.includeJobIdentifiers && !jobId.empty()) {
            writer.Member("jobId", jobId);
        }
    }
    void WriteUserSummaries(const AuditSnapshot &snapshot, JsonWriter &writer) const
    {
        SummaryBuilder builder;
        const std::vector<UserAuditSummary> summaries = builder.Build(snapshot);
        writer.ArrayMember("userSummaries");
        for (const UserAuditSummary &summary : summaries) {
            WriteUserSummary(summary, writer);
        }
        writer.EndArray();
    }
    void WriteUserSummary(const UserAuditSummary &summary, JsonWriter &writer) const
    {
        writer.BeginObject();
        writer.Member("userId", summary.userId);
        writer.Member("ownedJobs", summary.ownedJobs);
        writer.Member("observedEvents", summary.observedEvents);
        writer.Member("mismatchEvents", summary.mismatchEvents);
        writer.Member("missingOwnerEvents", summary.missingOwnerEvents);
        writer.Member("lastObservedAtMs", summary.lastObservedAt);
        writer.EndObject();
    }
};
class HistoryOwnerAuditor {
public:
    explicit HistoryOwnerAuditor(const AuditConfig &config = AuditConfig())
        : config_(ConfigPolicy::Normalize(config)), directory_(config_), buffer_(config_),
        policy_(config_.maxJobIdLength)
    {
    }
    OwnerChange RegisterOwner(const RegistrationRequest &request)
    {
        OwnerChange change = directory_.Register(request);
        statistics_.ObserveRegistration(change);
        if (change.Accepted()) {
            directory_.Touch(request.jobId, request.observedAt);
        }
        EventDraft draft = RegistrationEvent(request, change);
        Record(draft);
        return change;
    }
    bool RemoveOwner(const RemovalRequest &request)
    {
        const std::optional<OwnerRecord> removed = directory_.Remove(request.jobId);
        statistics_.ObserveRemoval(removed.has_value());
        EventDraft draft;
        draft.operation = AuditOperation::kOwnerRemove;
        draft.status = removed ? RouteStatus::kRecordAccepted : RouteStatus::kOwnerMissing;
        draft.jobId = request.jobId;
        draft.ownerUserId = removed ? removed->ownerUserId : INVALID_USER_ID;
        draft.currentUserId = request.actorUserId;
        draft.observedAt = request.observedAt;
        draft.detailCode = removed ? "owner_removed" : "owner_remove_missing";
        Record(draft);
        return removed.has_value();
    }
    RouteEvaluation AuditHistoryAdd(const RouteRequest &request)
    {
        RouteRequest normalized = request;
        normalized.operation = AuditOperation::kHistoryAdd;
        return AuditRoute(normalized);
    }
    RouteEvaluation AuditHistoryDelete(const RouteRequest &request)
    {
        RouteRequest normalized = request;
        normalized.operation = AuditOperation::kHistoryDelete;
        return AuditRoute(normalized);
    }
    RouteEvaluation AuditSelectedHistoryUser(const RouteRequest &request)
    {
        return AuditRoute(request);
    }
    std::optional<OwnerRecord> ResolveOwner(const JobId &jobId) const
    {
        return directory_.Find(jobId);
    }
    RouteEvaluation AuditOwnerResolution(const RouteRequest &request)
    {
        RouteRequest normalized = request;
        normalized.operation = AuditOperation::kOwnerResolve;
        const std::optional<OwnerRecord> owner = directory_.Find(normalized.jobId);
        RouteEvaluation evaluation = policy_.EvaluateResolution(normalized, owner);
        if (evaluation.CanUseOwnerData()) {
            directory_.Touch(normalized.jobId, normalized.observedAt);
        }
        Record(RouteEvent(normalized, evaluation));
        return evaluation;
    }
    QueryPage<OwnerRecord> QueryOwners(const OwnerFilter &filter = OwnerFilter()) const
    {
        return directory_.Query(filter);
    }
    QueryPage<AuditEvent> QueryEvents(const EventFilter &filter = EventFilter()) const
    {
        return buffer_.Query(filter);
    }
    std::optional<AuditEvent> LatestEvent() const
    {
        return buffer_.Latest();
    }
    CleanupSummary Cleanup(Timestamp now)
    {
        CleanupSummary summary;
        const std::vector<OwnerRecord> expired = directory_.PurgeIdle(now);
        summary.expiredOwners = expired.size();
        summary.expiredEvents = buffer_.Expire(now);
        statistics_.ObserveExpiration(summary);
        RecordCleanup(now, summary);
        summary.remainingOwners = directory_.Size();
        summary.remainingEvents = buffer_.Size();
        return summary;
    }
    AuditSnapshot Snapshot(Timestamp now) const
    {
        SnapshotBuilder builder;
        SnapshotInput input = {now, config_, directory_, buffer_, statistics_};
        return builder.Build(input);
    }
    std::string BuildTextReport(Timestamp now, const ReportOptions &options = ReportOptions()) const
    {
        TextReportBuilder builder;
        return builder.Build(Snapshot(now), options);
    }
    std::string BuildJsonReport(Timestamp now, const ReportOptions &options = ReportOptions()) const
    {
        JsonReportBuilder builder;
        return builder.Build(Snapshot(now), options);
    }
    std::vector<UserAuditSummary> BuildUserSummaries(Timestamp now) const
    {
        SummaryBuilder builder;
        return builder.Build(Snapshot(now));
    }
    std::vector<std::string> ValidateSnapshot(Timestamp now) const
    {
        SnapshotValidator validator;
        return validator.Validate(Snapshot(now));
    }
    AuditDifference CompareSnapshots(const AuditSnapshot &before, Timestamp now) const
    {
        SnapshotDiffer differ;
        return differ.Compare(before, Snapshot(now));
    }
    std::string Explain(const RouteEvaluation &evaluation) const
    {
        return policy_.Explain(evaluation);
    }
    const AuditConfig &Config() const
    {
        return config_;
    }
    size_t OwnerCount() const
    {
        return directory_.Size();
    }
    size_t EventCount() const
    {
        return buffer_.Size();
    }
    size_t DroppedEventCount() const
    {
        return buffer_.Dropped();
    }
    void ClearEvents()
    {
        buffer_.Clear();
    }
    void ResetStatistics()
    {
        statistics_.Reset();
    }
    void Reset()
    {
        directory_.Clear();
        buffer_.Reset();
        statistics_.Reset();
    }
    bool CheckInvariants() const
    {
        return ConfigPolicy::IsValid(config_) && directory_.HasConsistentKeys() &&
            directory_.Size() <= directory_.Capacity() && buffer_.Size() <= buffer_.Capacity() &&
            buffer_.HasMonotonicSequence();
    }
private:
    RouteEvaluation AuditRoute(const RouteRequest &request)
    {
        const std::optional<OwnerRecord> owner = directory_.Find(request.jobId);
        RouteEvaluation evaluation = policy_.Evaluate(request, owner);
        if (evaluation.CanUseOwnerData()) {
            directory_.Touch(request.jobId, request.observedAt);
        }
        Record(RouteEvent(request, evaluation));
        return evaluation;
    }
    EventDraft RouteEvent(const RouteRequest &request, const RouteEvaluation &evaluation) const
    {
        EventDraft draft;
        draft.operation = request.operation;
        draft.status = evaluation.status;
        draft.severity = policy_.SeverityFor(evaluation.status);
        draft.jobId = request.jobId;
        draft.ownerUserId = evaluation.ownerUserId;
        draft.currentUserId = request.currentUserId;
        draft.selectedUserId = evaluation.effectiveUserId;
        draft.explicitSelection = request.HasExplicitSelection();
        draft.observedAt = request.observedAt;
        draft.detailCode = DetailFor(evaluation);
        return draft;
    }
    std::string DetailFor(const RouteEvaluation &evaluation) const
    {
        if (evaluation.validation != ValidationCode::kOk) {
            return EnumCodec::Name(evaluation.validation);
        }
        return EnumCodec::Name(evaluation.status);
    }
    EventDraft RegistrationEvent(const RegistrationRequest &request, const OwnerChange &change) const
    {
        EventDraft draft;
        draft.operation = AuditOperation::kOwnerRegister;
        draft.status = change.Accepted() ? RouteStatus::kRecordAccepted : RouteStatus::kRecordRejected;
        draft.jobId = request.jobId;
        draft.currentUserId = request.ownerUserId;
        draft.observedAt = request.observedAt;
        draft.detailCode = change.Accepted() ? EnumCodec::Name(change.kind) : EnumCodec::Name(change.validation);
        if (change.record) {
            draft.ownerUserId = change.record->ownerUserId;
            draft.selectedUserId = change.record->ownerUserId;
        }
        return draft;
    }
    void RecordCleanup(Timestamp now, const CleanupSummary &summary)
    {
        if (summary.TotalExpired() == 0) {
            return;
        }
        EventDraft draft;
        draft.operation = AuditOperation::kMaintenance;
        draft.status = RouteStatus::kMaintenanceCompleted;
        draft.observedAt = now;
        draft.detailCode = "expired_owner_count_" + std::to_string(summary.expiredOwners) +
            "_event_count_" + std::to_string(summary.expiredEvents);
        Record(draft);
    }
    void Record(const EventDraft &draft)
    {
        const bool rejected = draft.status == RouteStatus::kRecordRejected;
        if (rejected && !config_.retainRejectedEvents) {
            return;
        }
        EventDraft normalized = draft;
        normalized.severity = policy_.SeverityFor(normalized.status);
        const AuditEvent event = buffer_.Append(normalized);
        statistics_.Observe(event);
    }
    AuditConfig config_;
    OwnerDirectory directory_;
    EventBuffer buffer_;
    AuditStatistics statistics_;
    RoutePolicy policy_;
};
} // namespace
} // namespace Print
} // namespace OHOS
