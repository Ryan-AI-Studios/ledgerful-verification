#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0A00
#include <Windows.h>
#include <bcrypt.h>
#include <psapi.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <iostream>
#include <iterator>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace {

constexpr DWORD observation_ms = 15000;
constexpr DWORD cleanup_ms = 3000;
constexpr std::size_t max_events = 512;

struct Pin {
    const wchar_t* name;
    DWORD bytes;
    std::string_view digest;
};
constexpr std::array<Pin, 6> pins{{
    {L"git.exe", 4422544, "cab4c4eea1d869cf9f7be73868dc9a90ad2df1b1b673e5f8c8714a576c25ea96"},
    {L"libiconv-2.dll", 1143148, "7a282a854e01be726c6cccfe46f548c716aa45b3014818468253aaa4efbcd067"},
    {L"libintl-8.dll", 298731, "0537c3dd2378218508ebe3cc416d72a99ee2d24ae1c5525e23458f32544ef861"},
    {L"libpcre2-8-0.dll", 717955, "c135a87ed0f11eae8ffc4cb469671ff0b3f5d71fab5fb024e9b1e7241ca25b52"},
    {L"libwinpthread-1.dll", 65442, "851f61482ad5b6aac7c6abc54bbe31d24f89e0ca683a75fcec2d47f86b2d2242"},
    {L"zlib1.dll", 128488, "93e9243a44c29200eeacaf9658efe2558581770e4b11ca4b500e18e424a6e3b5"},
}};

void require(bool condition, const char* error) {
    if (!condition) {
        throw error;
    }
}

struct Handle {
    HANDLE value = nullptr;
    Handle() = default;
    explicit Handle(HANDLE handle) : value(handle) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() { close(); }
    bool close() {
        if (!valid()) {
            return true;
        }
        const HANDLE previous = value;
        value = nullptr;
        return CloseHandle(previous) != FALSE;
    }
    bool valid() const { return value != nullptr && value != INVALID_HANDLE_VALUE; }
};

struct HashAlgorithm {
    BCRYPT_ALG_HANDLE value = nullptr;
    ~HashAlgorithm() {
        if (value != nullptr) {
            BCryptCloseAlgorithmProvider(value, 0);
        }
    }
};

class Attributes {
public:
    Attributes() {
        SIZE_T bytes = 0;
        const BOOL unexpected = InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
        require(!unexpected && GetLastError() == ERROR_INSUFFICIENT_BUFFER && bytes != 0,
                "attribute sizing failed");
        storage_.resize(bytes);
        list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage_.data());
        require(InitializeProcThreadAttributeList(list, 1, 0, &bytes) != FALSE,
                "attribute initialization failed");
    }
    Attributes(const Attributes&) = delete;
    Attributes& operator=(const Attributes&) = delete;
    ~Attributes() { DeleteProcThreadAttributeList(list); }
    LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
private:
    std::vector<unsigned char> storage_;
};

struct DebugPump {
    DEBUG_EVENT event{};
    Handle image;
    bool pending = false;
    bool exit_continued = false;
    bool image_close_failed = false;
    DWORD status = DBG_CONTINUE;

    bool next(DWORD wait_ms) {
        if (pending || exit_continued || WaitForDebugEvent(&event, wait_ms) == FALSE) {
            return false;
        }
        pending = true;
        const auto code = event.dwDebugEventCode;
        status = code == EXCEPTION_DEBUG_EVENT ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE;
        // The image file is ours to close. Windows owns debug process and thread handles.
        image.value = code == CREATE_PROCESS_DEBUG_EVENT ? event.u.CreateProcessInfo.hFile :
                      code == LOAD_DLL_DEBUG_EVENT ? event.u.LoadDll.hFile : nullptr;
        return true;
    }

    bool resume(DWORD pid) {
        if (!image.close()) {
            image_close_failed = true;
        }
        if (!pending || pid == 0 || event.dwProcessId != pid || event.dwThreadId == 0 ||
            ContinueDebugEvent(event.dwProcessId, event.dwThreadId, status) == FALSE) {
            return false;
        }
        pending = false;
        exit_continued = event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT;
        return true;
    }
};

struct Child {
    Handle process;
    Handle thread;
    DWORD pid = 0;
    DWORD tid = 0;
    bool launched = false;
    bool assigned = false;

    ~Child() {
        // Last resort. The explicit failure path drains events before waiting for process exit.
        if (process.valid() && WaitForSingleObject(process.value, 0) != WAIT_OBJECT_0) {
            TerminateProcess(process.value, 1);
        }
    }
};

struct JobCounts {
    const char* unavailable = "not_sampled";
    DWORD total = 0;
    DWORD active = 0;
    DWORD limit_terminated = 0;
};

JobCounts sample_job_counts(HANDLE job) {
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting{};
    if (QueryInformationJobObject(job, JobObjectBasicAccountingInformation,
                                  &accounting, sizeof(accounting), nullptr) == FALSE) {
        return {"query_refused"};
    }
    constexpr DWORD limit = 512;
    if (accounting.TotalProcesses > limit || accounting.ActiveProcesses > limit ||
        accounting.TotalTerminatedProcesses > limit) {
        return {"count_out_of_bounds"};
    }
    return {nullptr, accounting.TotalProcesses, accounting.ActiveProcesses, accounting.TotalTerminatedProcesses};
}

void write_job_counts(const char* checkpoint, const JobCounts& counts) {
    std::cerr << " job_" << checkpoint << '=';
    if (counts.unavailable != nullptr) {
        std::cerr << counts.unavailable;
    } else {
        std::cerr << counts.total << '/' << counts.active << '/' << counts.limit_terminated;
    }
}

constexpr DWORD job_roster_cap = 16;

struct alignas(JOBOBJECT_BASIC_PROCESS_ID_LIST) JobIdListBuffer {
    DWORD assigned;
    DWORD listed;
    ULONG_PTR ids[job_roster_cap];
};

constexpr std::size_t job_roster_header = offsetof(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList);
static_assert(alignof(JobIdListBuffer) == alignof(JOBOBJECT_BASIC_PROCESS_ID_LIST));
static_assert(offsetof(JobIdListBuffer, assigned) == offsetof(JOBOBJECT_BASIC_PROCESS_ID_LIST, NumberOfAssignedProcesses));
static_assert(offsetof(JobIdListBuffer, listed) == offsetof(JOBOBJECT_BASIC_PROCESS_ID_LIST, NumberOfProcessIdsInList));
static_assert(offsetof(JobIdListBuffer, ids) == job_roster_header);
static_assert(sizeof(JobIdListBuffer) == job_roster_header + job_roster_cap * sizeof(ULONG_PTR));

struct JobRoster {
    const char* classification = "inconclusive";
    JobCounts before;
    JobCounts after;
    DWORD assigned = job_roster_cap + 1;
    DWORD listed = job_roster_cap + 1;
};

JobRoster observe_job_roster(HANDLE job, const Child& child) {
    const DWORD original_pid = child.process.valid() ? GetProcessId(child.process.value) : 0;
    JobIdListBuffer buffer{};
    DWORD written = 0;
    JobRoster result;
    result.before = sample_job_counts(job);
    const bool read = QueryInformationJobObject(job, JobObjectBasicProcessIdList,
                                                &buffer, sizeof(buffer), &written) != FALSE;
    result.after = sample_job_counts(job);
    if (!read || written < job_roster_header || written > sizeof(buffer)) {
        return result;
    }
    result.assigned = buffer.assigned;
    result.listed = buffer.listed;
    if (buffer.assigned != buffer.listed || buffer.listed > job_roster_cap ||
        written < job_roster_header + buffer.listed * sizeof(ULONG_PTR) ||
        result.before.unavailable != nullptr || result.after.unavailable != nullptr ||
        result.before.total != result.after.total || result.before.active != result.after.active ||
        result.before.limit_terminated != result.after.limit_terminated ||
        result.before.active != buffer.assigned || result.before.total < result.before.active ||
        result.before.total < result.before.limit_terminated || original_pid == 0 ||
        original_pid != child.pid || GetProcessId(child.process.value) != original_pid) {
        return result;
    }

    bool original_listed = false;
    for (DWORD index = 0; index < buffer.listed; ++index) {
        const ULONG_PTR id = buffer.ids[index];
        const auto end = buffer.ids + index;
        if (id == 0 || std::find(buffer.ids, end, id) != end) {
            return result;
        }
        original_listed = original_listed || id == static_cast<ULONG_PTR>(original_pid);
    }
    if (buffer.listed == 0) {
        result.classification = "empty";
    } else if (!original_listed) {
        result.classification = "other_only";
    } else {
        result.classification = buffer.listed == 1 ? "original_only" : "original_plus_other";
    }
    return result;
}

void write_roster_count(const char* label, DWORD count) {
    std::cerr << ' ' << label << '=';
    if (count <= job_roster_cap) {
        std::cerr << count;
    } else {
        std::cerr << "unavailable";
    }
}

void write_job_roster(const char* checkpoint, const JobRoster& roster) {
    std::cerr << "MinGit Job roster checkpoint=" << checkpoint << " classification=" << roster.classification;
    write_job_counts("before_list", roster.before);
    write_job_counts("after_list", roster.after);
    write_roster_count("assigned", roster.assigned);
    write_roster_count("listed", roster.listed);
    std::cerr << '\n';
}

struct DuplicateObservation {
    const char* file_identity = nullptr;
    bool initial_breakpoint_continued = false;
    JobCounts before_resume;
    JobRoster stopped_on_duplicate;
};

std::wstring join(const std::wstring& directory, const wchar_t* name) {
    return directory + L"\\" + name;
}

FILE_ID_INFO file_id(HANDLE handle) {
    FILE_ID_INFO id{};
    require(GetFileInformationByHandleEx(handle, FileIdInfo, &id, sizeof(id)) != FALSE,
            "file identity unavailable");
    const auto& bytes = id.FileId.Identifier;
    require(std::any_of(std::begin(bytes), std::end(bytes), [](unsigned char b) { return b != 0; }),
            "empty file identity");
    return id;
}

enum class DllRefusalReason {
    executable_seen_as_dll,
    event_file_null,
    event_file_invalid,
    duplicate_package_event,
    file_id_unavailable,
    file_id_empty,
    volume_mismatch,
    file_id_mismatch,
};

struct DllRefusal {
    DllRefusalReason reason;
    std::size_t member;
};

const char* refusal_label(DllRefusalReason reason) {
    switch (reason) {
    case DllRefusalReason::executable_seen_as_dll: return "executable_seen_as_dll";
    case DllRefusalReason::event_file_null: return "event_file_null";
    case DllRefusalReason::event_file_invalid: return "event_file_invalid";
    case DllRefusalReason::duplicate_package_event: return "duplicate_package_event";
    case DllRefusalReason::file_id_unavailable: return "file_id_unavailable";
    case DllRefusalReason::file_id_empty: return "file_id_empty";
    case DllRefusalReason::volume_mismatch: return "volume_mismatch";
    case DllRefusalReason::file_id_mismatch: return "file_id_mismatch";
    }
    return "unknown";
}

bool on_ntfs(HANDLE handle) {
    std::array<wchar_t, 32> filesystem{};
    return GetVolumeInformationByHandleW(handle, nullptr, 0, nullptr, nullptr, nullptr,
                                         filesystem.data(), static_cast<DWORD>(filesystem.size())) != FALSE &&
           std::wstring_view(filesystem.data()) == L"NTFS";
}

bool same_file(const FILE_ID_INFO& left, const FILE_ID_INFO& right) {
    return left.VolumeSerialNumber == right.VolumeSerialNumber &&
           std::memcmp(left.FileId.Identifier, right.FileId.Identifier, sizeof(left.FileId.Identifier)) == 0;
}

const char* compare_duplicate_identity(HANDLE file, HANDLE reader, const FILE_ID_INFO& expected) {
    FILE_ID_INFO stage{};
    if (GetFileInformationByHandleEx(reader, FileIdInfo, &stage, sizeof(stage)) == FALSE ||
        !same_file(stage, expected)) {
        return "reader_identity_unavailable";
    }
    FILE_ID_INFO observed{};
    if (GetFileInformationByHandleEx(file, FileIdInfo, &observed, sizeof(observed)) == FALSE) {
        return "unavailable";
    }
    const auto& bytes = observed.FileId.Identifier;
    if (std::none_of(std::begin(bytes), std::end(bytes), [](unsigned char byte) { return byte != 0; })) {
        return "unavailable";
    }
    if (observed.VolumeSerialNumber != stage.VolumeSerialNumber) {
        return "different_volume";
    }
    return same_file(observed, stage) ? "same" : "different_file_id";
}

void verify_package_dll(std::size_t name, const Handle& file, LPVOID prior_base, const FILE_ID_INFO& expected) {
    if (name == 0) {
        throw DllRefusal{DllRefusalReason::executable_seen_as_dll, name};
    }
    if (file.value == nullptr) {
        throw DllRefusal{DllRefusalReason::event_file_null, name};
    }
    if (!file.valid()) {
        throw DllRefusal{DllRefusalReason::event_file_invalid, name};
    }
    if (prior_base != nullptr) {
        throw DllRefusal{DllRefusalReason::duplicate_package_event, name};
    }
    FILE_ID_INFO observed{};
    if (GetFileInformationByHandleEx(file.value, FileIdInfo, &observed, sizeof(observed)) == FALSE) {
        throw DllRefusal{DllRefusalReason::file_id_unavailable, name};
    }
    const auto& bytes = observed.FileId.Identifier;
    if (std::none_of(std::begin(bytes), std::end(bytes), [](unsigned char byte) { return byte != 0; })) {
        throw DllRefusal{DllRefusalReason::file_id_empty, name};
    }
    if (observed.VolumeSerialNumber != expected.VolumeSerialNumber) {
        throw DllRefusal{DllRefusalReason::volume_mismatch, name};
    }
    if (!same_file(observed, expected)) {
        throw DllRefusal{DllRefusalReason::file_id_mismatch, name};
    }
}

ULONGLONG process_creation(HANDLE process) {
    FILETIME creation{}, exit{}, kernel{}, user{};
    require(GetProcessTimes(process, &creation, &exit, &kernel, &user) != FALSE,
            "process creation time unavailable");
    return (static_cast<ULONGLONG>(creation.dwHighDateTime) << 32) | creation.dwLowDateTime;
}

using CompareHandles = BOOL (WINAPI*)(HANDLE, HANDLE);

CompareHandles resolve_compare_handles() {
    const HMODULE kernel = GetModuleHandleW(L"kernelbase.dll");
    require(kernel != nullptr, "process handle identity API module unavailable");
    const FARPROC address = GetProcAddress(kernel, "CompareObjectHandles");
    require(address != nullptr, "process handle identity API export unavailable");
    return reinterpret_cast<CompareHandles>(address);
}

LONGLONG file_size(HANDLE handle) {
    LARGE_INTEGER length{};
    require(GetFileSizeEx(handle, &length) != FALSE, "file size unavailable");
    return length.QuadPart;
}

void rewind_file(HANDLE handle) {
    require(SetFilePointerEx(handle, LARGE_INTEGER{}, nullptr, FILE_BEGIN) != FALSE, "file rewind failed");
}

void verify_pin(HANDLE handle, const Pin& pin, BCRYPT_ALG_HANDLE algorithm) {
    require(file_size(handle) == pin.bytes, "package length mismatch");
    rewind_file(handle);
    std::vector<unsigned char> bytes(pin.bytes);
    DWORD read = 0;
    require(ReadFile(handle, bytes.data(), pin.bytes, &read, nullptr) != FALSE && read == pin.bytes,
            "package read failed");
    std::array<unsigned char, 32> digest{};
    require(BCryptHash(algorithm, nullptr, 0, bytes.data(), read, digest.data(),
                       static_cast<ULONG>(digest.size())) == 0,
            "package hash failed");
    constexpr char hex[] = "0123456789abcdef";
    for (std::size_t index = 0; index < digest.size(); ++index) {
        require(pin.digest[index * 2] == hex[digest[index] >> 4] &&
                pin.digest[index * 2 + 1] == hex[digest[index] & 15], "package digest mismatch");
    }
}

std::size_t mapped_pin(HANDLE process, LPVOID base) {
    require(base != nullptr, "missing image base");
    std::array<wchar_t, 32768> path{};
    const auto capacity = static_cast<DWORD>(path.size());
    const DWORD written = K32GetMappedFileNameW(process, base, path.data(), capacity);
    require(written > 0 && written < capacity, "mapped image name unavailable");
    const std::wstring_view full_path(path.data(), written);
    const std::size_t slash = full_path.find_last_of(L"\\/");
    require(slash != std::wstring_view::npos && slash + 1 < full_path.size(), "mapped image basename unavailable");
    const auto basename = full_path.substr(slash + 1);
    const auto found = std::find_if(pins.begin(), pins.end(), [basename](const Pin& pin) {
        return CompareStringOrdinal(basename.data(), static_cast<int>(basename.size()),
                                    pin.name, -1, TRUE) == CSTR_EQUAL;
    });
    return static_cast<std::size_t>(found - pins.begin());
}

std::wstring child_environment(const std::wstring& directory) {
    std::array<wchar_t, MAX_PATH> system{};
    const UINT written = GetSystemWindowsDirectoryW(system.data(), static_cast<UINT>(system.size()));
    require(written > 0 && written < system.size(), "Windows directory unavailable");
    const std::wstring windows(system.data(), written);

    std::wstring block;
    for (const auto& setting : {L"GIT_CEILING_DIRECTORIES=" + directory,
                                std::wstring(L"GIT_CONFIG_GLOBAL=NUL"),
                                std::wstring(L"GIT_CONFIG_NOSYSTEM=1"),
                                L"PATH=" + join(windows, L"System32"), L"SystemRoot=" + windows}) {
        block += setting;
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}

void launch(Child& child, HANDLE job, const std::wstring& directory, std::array<HANDLE, 3>& stdio,
            JobCounts& before_resume) {
    Attributes attributes;
    require(UpdateProcThreadAttribute(attributes.list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, stdio.data(),
                                      sizeof(HANDLE) * stdio.size(), nullptr, nullptr) != FALSE,
            "stdio inheritance restriction failed");
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = stdio[0];
    startup.StartupInfo.hStdOutput = stdio[1];
    startup.StartupInfo.hStdError = stdio[2];
    startup.lpAttributeList = attributes.list;

    const std::wstring image = join(directory, pins.front().name);
    std::wstring command = L"\"" + image + L"\" hash-object -t blob --stdin";
    std::wstring environment = child_environment(directory);
    PROCESS_INFORMATION created{};
    constexpr DWORD flags = CREATE_SUSPENDED | DEBUG_ONLY_THIS_PROCESS | CREATE_NO_WINDOW |
                            CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
    require(CreateProcessW(image.c_str(), command.data(), nullptr, nullptr, TRUE, flags, environment.data(),
                           directory.c_str(), &startup.StartupInfo, &created) != FALSE,
            "original child launch failed");
    child.launched = true;
    child.process.value = created.hProcess;
    child.thread.value = created.hThread;
    child.pid = created.dwProcessId;
    child.tid = created.dwThreadId;
    require(child.process.valid() && child.thread.valid() && child.pid != 0 &&
            GetProcessId(child.process.value) == child.pid && GetThreadId(child.thread.value) == child.tid,
            "original launch handles invalid");
    require(DebugSetProcessKillOnExit(TRUE) != FALSE, "debugger exit cleanup unavailable");
    child.assigned = AssignProcessToJobObject(job, child.process.value) != FALSE;
    require(child.assigned, "original child could not enter the bounded job");
    const JobRoster pre_resume_roster = observe_job_roster(job, child);
    const DWORD previous_suspend_count = ResumeThread(child.thread.value);
    before_resume = pre_resume_roster.before;
    write_job_roster("before_resume", pre_resume_roster);
    require(previous_suspend_count == 1, "original child did not resume from suspension");
}

struct Observation {
    std::size_t unidentified_other_images = 0;
    DWORD exit_code = 0;
};

Observation observe(const Child& child, DebugPump& pump, HANDLE job, CompareHandles compare_handles,
                    const std::array<Handle, pins.size()>& readers,
                    const std::array<FILE_ID_INFO, pins.size()>& ids, ULONGLONG deadline, DuplicateObservation& duplicate) {
    const ULONGLONG creation = process_creation(child.process.value);
    require(creation != 0, "empty process creation time");
    std::set<LPVOID> active;
    std::array<LPVOID, pins.size()> package_bases{};
    bool created = false;
    bool breakpoint = false;
    Observation result;
    for (std::size_t count = 0; count < max_events; ++count) {
        const auto now = GetTickCount64();
        require(now < deadline, "debug observation deadline elapsed");
        require(pump.next(static_cast<DWORD>(deadline - now)),
                "debug event unavailable before deadline");
        const auto& event = pump.event;
        const auto code = event.dwDebugEventCode;
        const Handle& file = pump.image;
        require(GetTickCount64() < deadline && GetProcessId(child.process.value) == child.pid &&
                    process_creation(child.process.value) == creation && event.dwProcessId == child.pid &&
                    event.dwThreadId != 0 &&
                    (created || code == CREATE_PROCESS_DEBUG_EVENT), "event custody check failed");

        switch (code) {
        case CREATE_PROCESS_DEBUG_EVENT: {
            const auto& create = event.u.CreateProcessInfo;
            require(!created && event.dwThreadId == child.tid && create.hProcess != child.process.value &&
                        create.hThread != child.thread.value &&
                        compare_handles(child.process.value, create.hProcess) != FALSE &&
                        compare_handles(child.thread.value, create.hThread) != FALSE,
                    "first event did not bind the original process and thread");
            require(file.valid() && same_file(file_id(file.value), ids.front()) && create.lpBaseOfImage != nullptr &&
                        mapped_pin(child.process.value, create.lpBaseOfImage) == 0,
                    "main image identity did not match the held git.exe");
            active.insert(create.lpBaseOfImage);
            package_bases.front() = create.lpBaseOfImage;
            created = true;
            break;
        }
        case LOAD_DLL_DEBUG_EVENT: {
            const auto base = event.u.LoadDll.lpBaseOfDll;
            require(base != nullptr && active.insert(base).second, "duplicate or missing mapped image base");
            const auto name = mapped_pin(child.process.value, base);
            if (name < pins.size()) {
                try {
                    verify_package_dll(name, file, package_bases[name], ids[name]);
                } catch (const DllRefusal& refusal) {
                    if (refusal.reason == DllRefusalReason::duplicate_package_event) {
                        duplicate.file_identity = compare_duplicate_identity(file.value, readers[name].value, ids[name]);
                        duplicate.initial_breakpoint_continued = breakpoint;
                        duplicate.stopped_on_duplicate = observe_job_roster(job, child);
                    }
                    throw;
                }
                package_bases[name] = base;
            } else if (file.valid()) {
                const auto observed = file_id(file.value);
                require(std::none_of(ids.begin(), ids.end(), [&](const FILE_ID_INFO& id) {
                            return same_file(observed, id);
                        }), "held package identity appeared under a different name");
            } else {
                ++result.unidentified_other_images;
            }
            break;
        }
        case UNLOAD_DLL_DEBUG_EVENT: {
            const auto base = event.u.UnloadDll.lpBaseOfDll;
            require(base != nullptr && active.erase(base) == 1 &&
                        std::find(package_bases.begin(), package_bases.end(), base) == package_bases.end(),
                    "unexpected or package image unload");
            break;
        }
        case EXCEPTION_DEBUG_EVENT:
            require(!breakpoint && event.dwThreadId == child.tid &&
                        event.u.Exception.dwFirstChance == 1 &&
                        event.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT,
                    "unexpected debug exception");
            breakpoint = true;
            pump.status = DBG_CONTINUE;
            break;
        case CREATE_THREAD_DEBUG_EVENT:
        case EXIT_THREAD_DEBUG_EVENT:
        case OUTPUT_DEBUG_STRING_EVENT:
            break;
        case EXIT_PROCESS_DEBUG_EVENT:
            require(breakpoint && std::all_of(package_bases.begin(), package_bases.end(), [](LPVOID base) {
                        return base != nullptr;
                    }), "original child exited without the full package event witness");
            result.exit_code = event.u.ExitProcess.dwExitCode;
            require(pump.resume(child.pid) && !pump.image_close_failed && GetTickCount64() < deadline,
                    "final debug continuation failed");
            return result;
        default:
            throw "unexpected debug event";
        }
        const bool continued = pump.resume(child.pid);
        require(!pump.image_close_failed, "debug image handle did not close");
        require(continued && GetTickCount64() < deadline, "debug continuation failed or exceeded its bound");
    }
    throw "debug event bound exceeded";
}

void verify_git_output(HANDLE output, HANDLE errors) {
    constexpr std::string_view expected = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";
    constexpr LONGLONG max_output = 42;
    const auto length = file_size(output);
    require(length > 0 && length <= max_output && file_size(errors) == 0, "unexpected Git output length");
    rewind_file(output);
    std::array<char, max_output> bytes{};
    DWORD read = 0;
    require(ReadFile(output, bytes.data(), static_cast<DWORD>(length), &read, nullptr) != FALSE &&
                read == static_cast<DWORD>(length), "Git output read failed");
    const std::string_view observed(bytes.data(), read);
    require(observed.size() > expected.size() && observed.substr(0, expected.size()) == expected &&
                (observed.substr(expected.size()) == "\n" || observed.substr(expected.size()) == "\r\n"),
            "Git empty-input witness mismatch");
}

const char* sample_job_state(HANDLE job) {
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting{};
    if (QueryInformationJobObject(job, JobObjectBasicAccountingInformation,
                                  &accounting, sizeof(accounting), nullptr) == FALSE) {
        return "query_refused";
    }
    if (accounting.TotalProcesses != 1) {
        return "unexpected_process_total";
    }
    return accounting.ActiveProcesses == 0 ? "settled" : "active_remain";
}

std::string_view wait_for_job_state(HANDLE job, ULONGLONG deadline) {
    std::string_view state = "deadline_unobserved";
    while (GetTickCount64() < deadline) {
        state = sample_job_state(job);
        if (state != "active_remain") {
            return state == "settled" && GetTickCount64() >= deadline ? "settled_after_deadline" : state;
        }
        Sleep(15);
    }
    return state;
}

std::string_view observe_process_signal(HANDLE process, ULONGLONG deadline, bool exit_continued) {
    const ULONGLONG now = GetTickCount64();
    const DWORD wait_ms = exit_continued && now < deadline ? static_cast<DWORD>(deadline - now) : 0;
    switch (WaitForSingleObject(process, wait_ms)) {
    case WAIT_OBJECT_0: return GetTickCount64() < deadline ? "signaled" : "signaled_after_deadline";
    case WAIT_TIMEOUT: return "not_signaled";
    default: return "wait_refused";
    }
}

struct CleanupReport {
    std::string_view initial_event = "none";
    std::string_view termination = "not_requested";
    std::string_view drain = "unobserved";
    std::string_view process = "unbound";
    std::string_view job = "not_assigned";
    bool job_within_deadline = false;
    bool image_close_failed = false;
    bool verified = false;
};

CleanupReport settle_failed_child(const Child& child, HANDLE job, DebugPump& pump) {
    const ULONGLONG deadline = GetTickCount64() + cleanup_ms;
    CleanupReport report;
    const bool original = child.process.valid() && child.pid != 0 && GetProcessId(child.process.value) == child.pid;
    if (pump.pending) {
        report.initial_event = original ? (pump.resume(child.pid) ? "continued" : "continue_refused") : "unbound";
    }
    if (!pump.exit_continued) {
        if (child.assigned) {
            report.termination = TerminateJobObject(job, 1) != FALSE ? "job_requested" : "job_request_refused";
        } else if (original) {
            report.termination = TerminateProcess(child.process.value, 1) != FALSE ? "child_requested" : "child_request_refused";
        }
    }

    // The debugger must continue an exit event before Windows finishes process shutdown.
    if (original) {
        report.drain = pump.exit_continued ? "exit_continued" : "event_limit";
        for (std::size_t count = 0; count < max_events && !pump.exit_continued; ++count) {
            const ULONGLONG now = GetTickCount64();
            if (now >= deadline) {
                report.drain = pump.pending ? "pending_at_deadline" : "deadline";
                break;
            }
            if (!pump.pending && !pump.next(static_cast<DWORD>(deadline - now))) {
                report.drain = GetTickCount64() >= deadline ? "deadline" : "event_wait_refused";
                break;
            }
            if (!pump.resume(child.pid)) {
                if (pump.event.dwProcessId != child.pid || pump.event.dwThreadId == 0) {
                    report.drain = "event_not_owned";
                    break;
                }
                Sleep(10);
            }
        }
        if (pump.exit_continued) {
            report.drain = "exit_continued";
        }
        report.process = observe_process_signal(child.process.value, deadline, pump.exit_continued);
    }
    if (child.assigned) {
        // Without a continued exit event, take a single sample. Waiting could impede the debugger.
        if (pump.exit_continued && GetTickCount64() < deadline) {
            report.job = wait_for_job_state(job, deadline);
            report.job_within_deadline = report.job == "settled";
        } else {
            report.job = sample_job_state(job);
        }
    }
    report.image_close_failed = pump.image_close_failed;
    report.verified = pump.exit_continued && report.process == "signaled" &&
                      (!child.assigned || report.job_within_deadline) && !report.image_close_failed;
    return report;
}

Observation probe(const std::wstring& directory) {
    static_assert(sizeof(void*) == 8, "The native probe requires x64.");
    HashAlgorithm algorithm;
    require(BCryptOpenAlgorithmProvider(&algorithm.value, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0,
            "SHA-256 provider unavailable");
    std::array<Handle, pins.size()> readers;
    std::array<FILE_ID_INFO, pins.size()> identities{};
    for (std::size_t index = 0; index < pins.size(); ++index) {
        const auto path = join(directory, pins[index].name);
        readers[index].value = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                           OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        const HANDLE handle = readers[index].value;
        FILE_ATTRIBUTE_TAG_INFO tag{};
        require(readers[index].valid() &&
                    GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &tag, sizeof(tag)) != FALSE &&
                    (tag.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0 &&
                    on_ntfs(handle), "package reader did not open a regular NTFS member");
        verify_pin(handle, pins[index], algorithm.value);
        identities[index] = file_id(handle);
        require(std::none_of(identities.begin(), identities.begin() + index, [&](const FILE_ID_INFO& other) {
                    return same_file(identities[index], other);
                }), "two package readers have the same identity");
    }

    SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
    Handle input(CreateFileW(join(directory, L"probe.stdin").c_str(), GENERIC_READ, 0, &inherit,
                             OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    Handle output(CreateFileW(join(directory, L"probe.stdout").c_str(), GENERIC_READ | GENERIC_WRITE, 0, &inherit,
                              CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
    Handle errors(CreateFileW(join(directory, L"probe.stderr").c_str(), GENERIC_READ | GENERIC_WRITE, 0, &inherit,
                              CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
    require(input.valid() && output.valid() && errors.valid() && file_size(input.value) == 0,
            "controlled Git streams unavailable");
    std::array<HANDLE, 3> stdio{input.value, output.value, errors.value};

    Handle job(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    require(job.valid() && SetInformationJobObject(job.value, JobObjectExtendedLimitInformation,
                                                  &limits, sizeof(limits)) != FALSE,
            "bounded one-process job unavailable");

    const auto compare_handles = resolve_compare_handles();
    Child child;
    DebugPump pump;
    DuplicateObservation duplicate;
    try {
        const ULONGLONG deadline = GetTickCount64() + observation_ms;
        launch(child, job.value, directory, stdio, duplicate.before_resume);
        BOOL belongs = FALSE;
        require(IsProcessInJob(child.process.value, job.value, &belongs) != FALSE && belongs != FALSE,
                "job membership did not bind the original child");
        const Observation result = observe(child, pump, job.value, compare_handles, readers, identities, deadline, duplicate);
        require(observe_process_signal(child.process.value, deadline, true) == "signaled",
                "original child did not settle before the deadline");
        DWORD exit_code = 1;
        require(result.exit_code == 0 && GetExitCodeProcess(child.process.value, &exit_code) != FALSE && exit_code == 0,
                "original Git exit mismatch");
        const JobRoster after_exit_roster = observe_job_roster(job.value, child);
        const std::string_view job_state = wait_for_job_state(job.value, deadline);
        write_job_roster("after_exit", after_exit_roster);
        require(job_state == "settled", "original Job did not settle before the deadline");
        verify_git_output(output.value, errors.value);
        for (std::size_t index = 0; index < pins.size(); ++index) {
            verify_pin(readers[index].value, pins[index], algorithm.value);
            require(same_file(file_id(readers[index].value), identities[index]), "held reader identity changed");
        }
        require(GetTickCount64() < deadline, "final readback exceeded the deadline");
        return result;
    } catch (...) {
        if (child.launched) {
            const auto report = settle_failed_child(child, job.value, pump);
            if (duplicate.file_identity != nullptr) {
                JobCounts after_exit;
                if (report.process == "signaled" || report.process == "signaled_after_deadline") {
                    after_exit = sample_job_counts(job.value);
                }
                std::cerr << "MinGit duplicate observation file_identity=" << duplicate.file_identity
                          << " initial_breakpoint=" << (duplicate.initial_breakpoint_continued ? "after" : "before");
                write_job_counts("before_resume", duplicate.before_resume);
                write_job_counts("stopped_on_duplicate", duplicate.stopped_on_duplicate.before);
                write_job_counts("after_exit", after_exit);
                std::cerr << '\n';
                write_job_roster("stopped_on_duplicate", duplicate.stopped_on_duplicate);
                if (report.drain == "exit_continued" && report.process == "signaled") {
                    write_job_roster("after_duplicate_cleanup", observe_job_roster(job.value, child));
                }
            } else if (report.process == "signaled" || report.process == "signaled_after_deadline") {
                const JobCounts after_exit = sample_job_counts(job.value);
                std::cerr << "MinGit Job totals";
                write_job_counts("before_resume", duplicate.before_resume);
                write_job_counts("after_exit", after_exit);
                std::cerr << '\n';
            }
            std::cerr << "MinGit failure cleanup initial_event=" << report.initial_event
                      << " termination=" << report.termination << " drain=" << report.drain
                      << " process_signal=" << report.process << " job_accounting=" << report.job
                      << " image_handle_close_failed=" << (report.image_close_failed ? "yes" : "no")
                      << " settlement=" << (report.verified ? "verified" : "unverified") << '\n';
        }
        throw;
    }
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    try {
        require(argc == 2, "fixed staging directory argument required");
        const Observation result = probe(argv[1]);
        std::cout << "verified MinGit event files: 6; other image loads without identity: "
                  << result.unidentified_other_images << '\n';
        return 0;
    } catch (const DllRefusal& error) {
        std::cerr << "MinGit package DLL witness refused reason=" << refusal_label(error.reason) << " member=";
        if (error.member < pins.size()) {
            for (const wchar_t* character = pins[error.member].name; *character != L'\0'; ++character) {
                std::cerr.put(static_cast<char>(*character));
            }
        } else {
            std::cerr << "unknown";
        }
        std::cerr << '\n';
    } catch (const char* error) {
        std::cerr << "MinGit event observation refused: " << error << '\n';
    } catch (...) {
        std::cerr << "MinGit event observation refused: unexpected native failure\n";
    }
    return 1;
}
