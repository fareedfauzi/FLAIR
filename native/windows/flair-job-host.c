#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <softpub.h>
#include <wintrust.h>
#include <winver.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

enum {
    FLAIR_JOB_ERROR_USAGE = 240,
    FLAIR_JOB_ERROR_ALLOC = 241,
    FLAIR_JOB_ERROR_CREATE_JOB = 242,
    FLAIR_JOB_ERROR_SET_LIMITS = 243,
    FLAIR_JOB_ERROR_CREATE_PROCESS = 244,
    FLAIR_JOB_ERROR_ASSIGN_PROCESS = 245,
    FLAIR_JOB_ERROR_RESUME_PROCESS = 246,
    FLAIR_JOB_ERROR_WAIT = 247,
    FLAIR_JOB_ERROR_EXIT_CODE = 248,
    FLAIR_JOB_ERROR_SIGNATURE_INVALID = 249,
    FLAIR_JOB_ERROR_FILE_VERSION = 250,
    FLAIR_JOB_ERROR_SERVICE_QUERY = 251,
    FLAIR_JOB_ERROR_TOKEN_QUERY = 252
};

static int fail_with_win32(const wchar_t *operation, int exit_code);

static int report_file_version(const wchar_t *file_path) {
    DWORD ignored = 0;
    DWORD size = GetFileVersionInfoSizeW(file_path, &ignored);
    if (!size) return fail_with_win32(L"GetFileVersionInfoSizeW", FLAIR_JOB_ERROR_FILE_VERSION);
    BYTE *data = (BYTE *)malloc(size);
    if (!data) return FLAIR_JOB_ERROR_ALLOC;
    if (!GetFileVersionInfoW(file_path, 0, size, data)) {
        free(data);
        return fail_with_win32(L"GetFileVersionInfoW", FLAIR_JOB_ERROR_FILE_VERSION);
    }
    VS_FIXEDFILEINFO *info = NULL;
    UINT info_size = 0;
    if (!VerQueryValueW(data, L"\\", (LPVOID *)&info, &info_size) || !info || info_size < sizeof(VS_FIXEDFILEINFO)) {
        free(data);
        return fail_with_win32(L"VerQueryValueW", FLAIR_JOB_ERROR_FILE_VERSION);
    }
    wprintf(L"{\"schema\":\"flair.file-version/1\",\"version\":\"%u.%u.%u.%u\"}\n",
        HIWORD(info->dwFileVersionMS), LOWORD(info->dwFileVersionMS),
        HIWORD(info->dwFileVersionLS), LOWORD(info->dwFileVersionLS));
    free(data);
    return 0;
}

static const wchar_t *service_state_name(DWORD state) {
    switch (state) {
        case SERVICE_STOPPED: return L"stopped";
        case SERVICE_START_PENDING: return L"start-pending";
        case SERVICE_STOP_PENDING: return L"stop-pending";
        case SERVICE_RUNNING: return L"running";
        case SERVICE_CONTINUE_PENDING: return L"continue-pending";
        case SERVICE_PAUSE_PENDING: return L"pause-pending";
        case SERVICE_PAUSED: return L"paused";
        default: return L"unknown";
    }
}

static int report_service_status(const wchar_t *service_name) {
    SC_HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!manager) return fail_with_win32(L"OpenSCManagerW", FLAIR_JOB_ERROR_SERVICE_QUERY);
    SC_HANDLE service = OpenServiceW(manager, service_name, SERVICE_QUERY_STATUS);
    if (!service) {
        DWORD error = GetLastError();
        CloseServiceHandle(manager);
        if (error == ERROR_SERVICE_DOES_NOT_EXIST) {
            wprintf(L"{\"schema\":\"flair.service-status/1\",\"installed\":false,\"state\":\"missing\"}\n");
            return 0;
        }
        if (error == ERROR_ACCESS_DENIED) {
            wprintf(L"{\"schema\":\"flair.service-status/1\",\"installed\":null,\"state\":\"access-denied\",\"win32\":%lu}\n", error);
            return 0;
        }
        SetLastError(error);
        return fail_with_win32(L"OpenServiceW", FLAIR_JOB_ERROR_SERVICE_QUERY);
    }
    SERVICE_STATUS_PROCESS status;
    DWORD bytes_needed = 0;
    if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (LPBYTE)&status, sizeof(status), &bytes_needed)) {
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        return fail_with_win32(L"QueryServiceStatusEx", FLAIR_JOB_ERROR_SERVICE_QUERY);
    }
    wprintf(L"{\"schema\":\"flair.service-status/1\",\"installed\":true,\"state\":\"%ls\",\"process_id\":%lu}\n",
        service_state_name(status.dwCurrentState), status.dwProcessId);
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return 0;
}

static int report_elevation(void) {
    HANDLE token = NULL;
    TOKEN_ELEVATION elevation;
    DWORD returned = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return fail_with_win32(L"OpenProcessToken", FLAIR_JOB_ERROR_TOKEN_QUERY);
    if (!GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &returned)) {
        CloseHandle(token);
        return fail_with_win32(L"GetTokenInformation", FLAIR_JOB_ERROR_TOKEN_QUERY);
    }
    CloseHandle(token);
    wprintf(L"{\"schema\":\"flair.elevation/1\",\"elevated\":%ls}\n", elevation.TokenIsElevated ? L"true" : L"false");
    return 0;
}

static int verify_authenticode(const wchar_t *file_path) {
    WINTRUST_FILE_INFO file_info;
    WINTRUST_DATA trust_data;
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    ZeroMemory(&file_info, sizeof(file_info));
    ZeroMemory(&trust_data, sizeof(trust_data));
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = file_path;
    trust_data.cbStruct = sizeof(trust_data);
    trust_data.dwUIChoice = WTD_UI_NONE;
    trust_data.fdwRevocationChecks = WTD_REVOKE_NONE;
    trust_data.dwUnionChoice = WTD_CHOICE_FILE;
    trust_data.pFile = &file_info;
    trust_data.dwStateAction = WTD_STATEACTION_VERIFY;
    trust_data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_SAFER_FLAG;
    LONG status = WinVerifyTrust(NULL, &policy, &trust_data);
    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &policy, &trust_data);
    if (status == ERROR_SUCCESS) {
        wprintf(L"{\"schema\":\"flair.authenticode/1\",\"status\":\"valid\",\"trust_status\":0}\n");
        return 0;
    }
    const wchar_t *result = (status == TRUST_E_NOSIGNATURE || status == TRUST_E_SUBJECT_FORM_UNKNOWN || status == TRUST_E_PROVIDER_UNKNOWN)
        ? L"unsigned"
        : L"invalid";
    wprintf(L"{\"schema\":\"flair.authenticode/1\",\"status\":\"%ls\",\"trust_status\":%ld}\n", result, status);
    return FLAIR_JOB_ERROR_SIGNATURE_INVALID;
}

static int fail_with_win32(const wchar_t *operation, int exit_code) {
    fwprintf(stderr, L"FLAIR_JOB_HOST_ERROR operation=%ls win32=%lu\n", operation, GetLastError());
    fflush(stderr);
    return exit_code;
}

static void append_char(wchar_t *buffer, size_t *position, wchar_t value) {
    buffer[(*position)++] = value;
}

static void append_repeat(wchar_t *buffer, size_t *position, wchar_t value, size_t count) {
    while (count--) append_char(buffer, position, value);
}

/* Quote argv using the CommandLineToArgvW/MSVC parsing rules. */
static wchar_t *build_command_line(int argc, wchar_t **argv, int start) {
    size_t capacity = 1;
    int i;
    for (i = start; i < argc; i++) capacity += (wcslen(argv[i]) * 2) + 4;
    wchar_t *buffer = (wchar_t *)calloc(capacity, sizeof(wchar_t));
    if (!buffer) return NULL;
    size_t position = 0;
    for (i = start; i < argc; i++) {
        const wchar_t *argument = argv[i];
        const int quote = argument[0] == L'\0' || wcspbrk(argument, L" \t\"") != NULL;
        size_t backslashes = 0;
        if (i > start) append_char(buffer, &position, L' ');
        if (quote) append_char(buffer, &position, L'\"');
        while (*argument) {
            if (*argument == L'\\') {
                backslashes++;
            } else if (*argument == L'\"') {
                append_repeat(buffer, &position, L'\\', (backslashes * 2) + 1);
                append_char(buffer, &position, L'\"');
                backslashes = 0;
            } else {
                append_repeat(buffer, &position, L'\\', backslashes);
                backslashes = 0;
                append_char(buffer, &position, *argument);
            }
            argument++;
        }
        append_repeat(buffer, &position, L'\\', quote ? backslashes * 2 : backslashes);
        if (quote) append_char(buffer, &position, L'\"');
    }
    buffer[position] = L'\0';
    return buffer;
}

int wmain(int argc, wchar_t **argv) {
    if (argc == 2 && wcscmp(argv[1], L"--flair-job-host-version") == 0) {
        wprintf(L"flair-job-host/1.0.0\n");
        return 0;
    }
    if (argc == 3 && wcscmp(argv[1], L"--verify-signature") == 0) {
        return verify_authenticode(argv[2]);
    }
    if (argc == 3 && wcscmp(argv[1], L"--file-version") == 0) {
        return report_file_version(argv[2]);
    }
    if (argc == 3 && wcscmp(argv[1], L"--service-status") == 0) {
        return report_service_status(argv[2]);
    }
    if (argc == 2 && wcscmp(argv[1], L"--elevation-status") == 0) {
        return report_elevation();
    }
    if (argc < 4 || wcscmp(argv[1], L"--") != 0) {
        fwprintf(stderr, L"Usage: flair-job-host.exe -- <working-directory> <executable> [arguments...]\n");
        return FLAIR_JOB_ERROR_USAGE;
    }

    wchar_t *command_line = build_command_line(argc, argv, 3);
    if (!command_line) return FLAIR_JOB_ERROR_ALLOC;

    HANDLE job = CreateJobObjectW(NULL, NULL);
    if (!job) {
        free(command_line);
        return fail_with_win32(L"CreateJobObjectW", FLAIR_JOB_ERROR_CREATE_JOB);
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
    ZeroMemory(&limits, sizeof(limits));
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
        CloseHandle(job);
        free(command_line);
        return fail_with_win32(L"SetInformationJobObject", FLAIR_JOB_ERROR_SET_LIMITS);
    }

    STARTUPINFOW startup;
    PROCESS_INFORMATION process;
    ZeroMemory(&startup, sizeof(startup));
    ZeroMemory(&process, sizeof(process));
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);

    if (!CreateProcessW(argv[3], command_line, NULL, NULL, TRUE,
            CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            NULL, argv[2], &startup, &process)) {
        CloseHandle(job);
        free(command_line);
        return fail_with_win32(L"CreateProcessW", FLAIR_JOB_ERROR_CREATE_PROCESS);
    }
    free(command_line);

    if (!AssignProcessToJobObject(job, process.hProcess)) {
        TerminateProcess(process.hProcess, FLAIR_JOB_ERROR_ASSIGN_PROCESS);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        CloseHandle(job);
        return fail_with_win32(L"AssignProcessToJobObject", FLAIR_JOB_ERROR_ASSIGN_PROCESS);
    }
    if (ResumeThread(process.hThread) == (DWORD)-1) {
        TerminateJobObject(job, FLAIR_JOB_ERROR_RESUME_PROCESS);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        CloseHandle(job);
        return fail_with_win32(L"ResumeThread", FLAIR_JOB_ERROR_RESUME_PROCESS);
    }
    CloseHandle(process.hThread);

    if (WaitForSingleObject(process.hProcess, INFINITE) != WAIT_OBJECT_0) {
        TerminateJobObject(job, FLAIR_JOB_ERROR_WAIT);
        CloseHandle(process.hProcess);
        CloseHandle(job);
        return fail_with_win32(L"WaitForSingleObject", FLAIR_JOB_ERROR_WAIT);
    }
    DWORD child_exit_code = 0;
    if (!GetExitCodeProcess(process.hProcess, &child_exit_code)) {
        CloseHandle(process.hProcess);
        CloseHandle(job);
        return fail_with_win32(L"GetExitCodeProcess", FLAIR_JOB_ERROR_EXIT_CODE);
    }
    CloseHandle(process.hProcess);
    CloseHandle(job);
    return (int)child_exit_code;
}
