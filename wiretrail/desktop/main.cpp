// Wiretrail.exe: a window of its own for the app. It starts the local service, shows its page, and
// takes the service down with it. Everything else is in the service and the page.
// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef UNICODE
#define UNICODE
#endif
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <wrl.h>
#include <wrl/event.h>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include "WebView2.h"
#include "WebView2EnvironmentOptions.h"

using Microsoft::WRL::Callback;
using Microsoft::WRL::ComPtr;
namespace fs = std::filesystem;

static const wchar_t* const CLASS = L"WiretrailWindow";
static const wchar_t* const NAME = L"" APP_NAME;
enum { WM_SERVICE_READY = WM_APP + 1, WM_SERVICE_GONE };

static HWND window;
static ComPtr<ICoreWebView2Controller> controller;
static ComPtr<ICoreWebView2> view;
static PROCESS_INFORMATION service{};
static HANDLE job;
static int port = 4780;
static bool ready, shown;
static std::wstring toOpen;
static fs::path home, own, logFile;

static std::wstring env(const wchar_t* name) {
    wchar_t b[4096];
    DWORD n = GetEnvironmentVariableW(name, b, 4096);
    return n && n < 4096 ? std::wstring(b, n) : L"";
}
static fs::path localFolder() {
    PWSTR p = nullptr;
    fs::path r;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &p))) r = fs::path(p) / L"Wiretrail";
    CoTaskMemFree(p);
    return r;
}
static std::wstring wide(const std::string& s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}
static std::wstring origin() { return L"http://127.0.0.1:" + std::to_wstring(port); }

/** settings.ini next to the program: NAME=value lines that become environment variables. */
static void settings() {
    std::ifstream f(home / L"settings.ini");
    for (std::string l; std::getline(f, l);) {
        if (!l.empty() && l.back() == '\r') l.pop_back();
        auto at = l.find('=');
        if (l.empty() || l[0] == '#' || l[0] == ';' || at == std::string::npos) continue;
        std::wstring k = wide(l.substr(0, at));
        if (k.rfind(L"WIRETRAIL_", 0) == 0 && env(k.c_str()).empty()) SetEnvironmentVariableW(k.c_str(), wide(l.substr(at + 1)).c_str());
    }
    // A copy that brings its own runtime keeps its data in the user's folder, unless told otherwise.
    std::error_code ec;
    if (env(L"WIRETRAIL_DATA").empty() && fs::exists(home / L"runtime" / L"node.exe", ec)) SetEnvironmentVariableW(L"WIRETRAIL_DATA", own.c_str());
}

static bool freePort(int p) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    BOOL only = TRUE;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (char*)&only, sizeof only);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)p);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    bool ok = bind(s, (sockaddr*)&a, sizeof a) == 0;
    closesocket(s);
    return ok;
}
static bool answers() {
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    bool ok = connect(s, (sockaddr*)&a, sizeof a) == 0;
    closesocket(s);
    return ok;
}
/** Whether this app's own service already answers there, for example one started from the command line. Two of them cannot share one database. */
static bool ours() {
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    DWORD wait = 1500;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&wait, sizeof wait);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    std::string got;
    if (connect(s, (sockaddr*)&a, sizeof a) == 0) {
        std::string ask = "GET / HTTP/1.1\r\nHost: 127.0.0.1:" + std::to_string(port) + "\r\nConnection: close\r\n\r\n";
        send(s, ask.c_str(), (int)ask.size(), 0);
        char b[4096];
        for (int n; got.size() < 65536 && (n = recv(s, b, sizeof b, 0)) > 0;) got.append(b, n);
    }
    closesocket(s);
    return got.find("wiretrail-key") != std::string::npos;
}
static fs::path findNode() {
    std::error_code ec;
    if (fs::exists(home / L"runtime" / L"node.exe", ec)) return home / L"runtime" / L"node.exe";
    wchar_t b[MAX_PATH * 2];
    if (SearchPathW(nullptr, L"node.exe", nullptr, MAX_PATH * 2, b, nullptr)) return b;
    fs::path p = fs::path(env(L"ProgramFiles")) / L"nodejs" / L"node.exe";
    return fs::exists(p, ec) ? p : fs::path();
}

static bool startService() {
    fs::path node = findNode(), server = home / L"dist" / L"server.mjs";
    std::error_code ec;
    if (node.empty()) { MessageBoxW(window, L"Node.js was not found. Install Node.js 22 or later, or use the packaged version, which brings its own.", NAME, MB_ICONERROR); return false; }
    if (!fs::exists(server, ec)) { MessageBoxW(window, L"The app has not been built yet. Run Wiretrail.cmd once, or: node tools/build.mjs", NAME, MB_ICONERROR); return false; }
    if (!freePort(port) && ours()) { PostMessageW(window, WM_SERVICE_READY, 0, 0); return true; }
    while (!freePort(port) && port < 4799) port++;
    SetEnvironmentVariableW(L"WIRETRAIL_PORT", std::to_wstring(port).c_str());
    SetEnvironmentVariableW(L"WIRETRAIL_DESKTOP", L"1");
    SECURITY_ATTRIBUTES inherit{sizeof inherit, nullptr, TRUE};
    HANDLE log = CreateFileW(logFile.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &inherit, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    STARTUPINFOW si{};
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = si.hStdError = log;
    std::wstring line = L"\"" + node.wstring() + L"\" --no-warnings \"" + server.wstring() + L"\"";
    // The job ends the service and its engines with this window, whatever happens to it.
    job = CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};
    limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limit, sizeof limit);
    BOOL ok = CreateProcessW(nullptr, line.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, home.c_str(), &si, &service);
    if (log != INVALID_HANDLE_VALUE) CloseHandle(log);
    if (!ok) { MessageBoxW(window, L"The service could not be started.", NAME, MB_ICONERROR); return false; }
    AssignProcessToJobObject(job, service.hProcess);
    ResumeThread(service.hThread);
    std::thread([] {
        for (;;) {
            if (WaitForSingleObject(service.hProcess, 80) == WAIT_OBJECT_0) { PostMessageW(window, WM_SERVICE_GONE, 0, 0); return; }
            if (answers()) break;
        }
        PostMessageW(window, WM_SERVICE_READY, 0, 0);
        WaitForSingleObject(service.hProcess, INFINITE);
        PostMessageW(window, WM_SERVICE_GONE, 1, 0);
    }).detach();
    return true;
}

static std::wstring jsonText(const std::wstring& s) {
    std::wstring o = L"\"";
    for (wchar_t c : s) {
        if (c == L'"' || c == L'\\') o += L'\\';
        if (c < 32) { wchar_t b[8]; swprintf_s(b, L"\\u%04x", c); o += b; } else o += c;
    }
    return o + L"\"";
}
static void offerFile() {
    if (!shown || toOpen.empty() || !view) return;
    view->PostWebMessageAsJson((L"{\"open\":" + jsonText(toOpen) + L"}").c_str());
    toOpen.clear();
}
/** What shows where the page has not been drawn yet: at the start, and at the edges while the window grows. */
static unsigned backdrop = 0xf0f0f0;
static bool nightLook = false;
static void setBackdrop() {
    ComPtr<ICoreWebView2Controller2> c2;
    if (controller && SUCCEEDED(controller.As(&c2))) c2->put_DefaultBackgroundColor({255, (BYTE)(backdrop >> 16), (BYTE)(backdrop >> 8), (BYTE)backdrop});
}
/** Colors of the title bar, given as 0xRRGGBB. */
static void paintBar(unsigned bg, unsigned fg, bool night) {
    backdrop = night ? bg : 0xf0f0f0;
    nightLook = night;
    setBackdrop();
    auto ref = [](unsigned c) { return RGB(c >> 16 & 255, c >> 8 & 255, c & 255); };
    BOOL dark = night;
    COLORREF b = ref(bg), f = ref(fg);
    DwmSetWindowAttribute(window, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &dark, sizeof dark);
    DwmSetWindowAttribute(window, 35 /* DWMWA_CAPTION_COLOR */, &b, sizeof b);
    DwmSetWindowAttribute(window, 36 /* DWMWA_TEXT_COLOR */, &f, sizeof f);
}
static void navigate() { if (view && ready) view->Navigate((origin() + L"/").c_str()); }
static void fit() { if (controller) { RECT r; GetClientRect(window, &r); controller->put_Bounds(r); } }

static void createView() {
    auto options = Microsoft::WRL::Make<CoreWebView2EnvironmentOptions>();
    options->put_AdditionalBrowserArguments(L"--disable-background-networking --no-first-run --disable-features=ElasticOverscroll,msEdgeElasticOverscroll");
    HRESULT hr = CreateCoreWebView2EnvironmentWithOptions(nullptr, (own / L"window").c_str(), options.Get(), Callback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler>([](HRESULT, ICoreWebView2Environment* e) -> HRESULT {
        if (!e) { MessageBoxW(window, L"Microsoft Edge WebView2 could not be started.", NAME, MB_ICONERROR); PostQuitMessage(1); return S_OK; }
        e->CreateCoreWebView2Controller(window, Callback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler>([](HRESULT, ICoreWebView2Controller* c) -> HRESULT {
            if (!c) { PostQuitMessage(1); return S_OK; }
            controller = c;
            controller->get_CoreWebView2(&view);
            setBackdrop();
            ComPtr<ICoreWebView2Settings> s;
            view->get_Settings(&s);
            s->put_AreDevToolsEnabled(env(L"WIRETRAIL_DEVTOOLS").empty() ? FALSE : TRUE);
            s->put_IsStatusBarEnabled(FALSE);
            s->put_IsZoomControlEnabled(FALSE);
            // Ctrl+F, Ctrl+N, Ctrl+R and the rest belong to the app, as they do in Wireshark.
            ComPtr<ICoreWebView2Settings3> s3;
            if (SUCCEEDED(s.As(&s3))) s3->put_AreBrowserAcceleratorKeysEnabled(FALSE);
            // Two fingers scroll the list. They neither leave the page nor enlarge it.
            ComPtr<ICoreWebView2Settings5> s5;
            if (SUCCEEDED(s.As(&s5))) s5->put_IsPinchZoomEnabled(FALSE);
            ComPtr<ICoreWebView2Settings6> s6;
            if (SUCCEEDED(s.As(&s6))) s6->put_IsSwipeNavigationEnabled(FALSE);
            // This window shows its own service and nothing else.
            view->add_NavigationStarting(Callback<ICoreWebView2NavigationStartingEventHandler>([](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs* a) -> HRESULT {
                LPWSTR u = nullptr;
                a->get_Uri(&u);
                std::wstring uri = u ? u : L"";
                CoTaskMemFree(u);
                if (uri.rfind(origin() + L"/", 0) != 0 && uri != L"about:blank") a->put_Cancel(TRUE);
                return S_OK;
            }).Get(), nullptr);
            view->add_NewWindowRequested(Callback<ICoreWebView2NewWindowRequestedEventHandler>([](ICoreWebView2*, ICoreWebView2NewWindowRequestedEventArgs* a) -> HRESULT {
                LPWSTR u = nullptr;
                a->get_Uri(&u);
                std::wstring uri = u ? u : L"";
                CoTaskMemFree(u);
                if (uri.rfind(origin(), 0) != 0 && uri.rfind(L"blob:" + origin(), 0) != 0) a->put_Handled(TRUE);
                return S_OK;
            }).Get(), nullptr);
            view->add_PermissionRequested(Callback<ICoreWebView2PermissionRequestedEventHandler>([](ICoreWebView2*, ICoreWebView2PermissionRequestedEventArgs* a) -> HRESULT {
                COREWEBVIEW2_PERMISSION_KIND k;
                a->get_PermissionKind(&k);
                a->put_State(k == COREWEBVIEW2_PERMISSION_KIND_CLIPBOARD_READ ? COREWEBVIEW2_PERMISSION_STATE_ALLOW : COREWEBVIEW2_PERMISSION_STATE_DENY);
                return S_OK;
            }).Get(), nullptr);
            view->add_DocumentTitleChanged(Callback<ICoreWebView2DocumentTitleChangedEventHandler>([](ICoreWebView2* v, IUnknown*) -> HRESULT {
                LPWSTR t = nullptr;
                v->get_DocumentTitle(&t);
                if (t) SetWindowTextW(window, t);
                CoTaskMemFree(t);
                return S_OK;
            }).Get(), nullptr);
            // The page says when it is ready to take a file, and when the person wants to quit.
            view->add_WebMessageReceived(Callback<ICoreWebView2WebMessageReceivedEventHandler>([](ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs* a) -> HRESULT {
                LPWSTR m = nullptr;
                if (SUCCEEDED(a->TryGetWebMessageAsString(&m)) && m) {
                    if (!wcscmp(m, L"ready")) { shown = true; offerFile(); }
                    unsigned bg, fg, night;
                    if (swscanf_s(m, L"bar:%6x:%6x:%u", &bg, &fg, &night) == 3) { paintBar(bg, fg, night != 0); std::wofstream(own / L"look.txt") << m; }
                    if (!wcscmp(m, L"quit")) PostMessageW(window, WM_CLOSE, 0, 0);
                }
                CoTaskMemFree(m);
                return S_OK;
            }).Get(), nullptr);
            fit();
            controller->MoveFocus(COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC);
            navigate();
            return S_OK;
        }).Get());
        return S_OK;
    }).Get());
    if (FAILED(hr)) {
        MessageBoxW(window, L"This needs the Microsoft Edge WebView2 runtime, which comes with Windows 11. On Windows 10 it can be installed from microsoft.com.", NAME, MB_ICONERROR);
        PostQuitMessage(1);
    }
}

static void serviceGone(bool started) {
    std::ifstream f(logFile, std::ios::binary);
    std::stringstream all;
    all << f.rdbuf();
    std::string t = all.str();
    if (t.size() > 700) t = "..." + t.substr(t.size() - 700);
    MessageBoxW(window, ((started ? L"The service has stopped.\n\n" : L"The service could not start.\n\n") + wide(t) + L"\n\nThe whole log: " + logFile.wstring()).c_str(), NAME, MB_ICONERROR);
    PostQuitMessage(1);
}

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_SIZE: fit(); return 0;
    case WM_SETFOCUS: if (controller) controller->MoveFocus(COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC); return 0;
    case WM_DPICHANGED: { auto r = (RECT*)l; SetWindowPos(h, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE); return 0; }
    case WM_GETMINMAXINFO: { auto i = (MINMAXINFO*)l; UINT d = GetDpiForWindow(h); i->ptMinTrackSize = {MulDiv(1000, d, 96), MulDiv(620, d, 96)}; return 0; }
    case WM_COPYDATA: {                       // a second start hands its file over
        auto c = (COPYDATASTRUCT*)l;
        if (c->dwData == 1 && c->cbData >= 2) { toOpen.assign((wchar_t*)c->lpData, c->cbData / 2 - 1); offerFile(); }
        if (IsIconic(h)) ShowWindow(h, SW_RESTORE);
        SetForegroundWindow(h);
        return TRUE;
    }
    case WM_SERVICE_READY: ready = true; navigate(); return 0;
    case WM_SERVICE_GONE: serviceGone(w != 0); return 0;
    case WM_ERASEBKGND: { RECT r; GetClientRect(h, &r); HBRUSH b = CreateSolidBrush(RGB(backdrop >> 16 & 255, backdrop >> 8 & 255, backdrop & 255)); FillRect((HDC)w, &r, b); DeleteObject(b); return 1; }
    case WM_PAINT: {                          // what shows for the second before the page is there
        PAINTSTRUCT p;
        HDC dc = BeginPaint(h, &p);
        RECT r;
        GetClientRect(h, &r);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, nightLook ? RGB(200, 200, 200) : RGB(70, 70, 70));
        HFONT f = CreateFontW(-MulDiv(15, GetDpiForWindow(h), 72), 0, 0, 0, FW_NORMAL, 0, 0, 0, 0, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
        auto old = SelectObject(dc, f);
        DrawTextW(dc, L"Starting " APP_NAME L"...", -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        SelectObject(dc, old);
        DeleteObject(f);
        EndPaint(h, &p);
        return 0;
    }
    case WM_CLOSE: {
        WINDOWPLACEMENT p{sizeof p};
        if (GetWindowPlacement(h, &p)) { std::ofstream f(own / L"window.dat", std::ios::binary); f.write((char*)&p, sizeof p); }
        DestroyWindow(h);
        return 0;
    }
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show) {
    int count = 0;
    LPWSTR* args = CommandLineToArgvW(GetCommandLineW(), &count);
    std::error_code ec;
    if (count > 1) { fs::path p = fs::absolute(args[1], ec); if (fs::is_regular_file(p, ec)) toOpen = p.wstring(); }
    LocalFree(args);

    CreateMutexW(nullptr, FALSE, L"Local\\WiretrailDesktop");
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND other = nullptr;
        for (int i = 0; i < 50 && !(other = FindWindowW(CLASS, nullptr)); i++) Sleep(100);
        if (other) {
            DWORD pid = 0;
            GetWindowThreadProcessId(other, &pid);
            AllowSetForegroundWindow(pid);
            COPYDATASTRUCT c{1, (DWORD)((toOpen.size() + 1) * 2), toOpen.data()};
            SendMessageW(other, WM_COPYDATA, 0, (LPARAM)&c);
        }
        return 0;
    }
    wchar_t self[MAX_PATH * 4];
    GetModuleFileNameW(nullptr, self, MAX_PATH * 4);
    home = fs::path(self).parent_path();
    own = localFolder();
    fs::create_directories(own, ec);
    logFile = own / L"service.log";
    settings();
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    (void)CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    WNDCLASSEXW c{sizeof c};
    c.lpfnWndProc = proc;
    c.hInstance = instance;
    c.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(1));
    c.hIconSm = (HICON)LoadImageW(instance, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0);
    c.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    c.hbrBackground = CreateSolidBrush(RGB(0xf0, 0xf0, 0xf0));
    c.lpszClassName = CLASS;
    RegisterClassExW(&c);
    UINT dpi = GetDpiForSystem();
    window = CreateWindowExW(0, CLASS, NAME, WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, MulDiv(1600, dpi, 96), MulDiv(980, dpi, 96), nullptr, nullptr, instance, nullptr);
    {                                             // as it looked the last time, until the page says what it should be
        std::wifstream f(own / L"look.txt");
        std::wstring line;
        unsigned bg = 0xffffff, fg = 0, night = 0;
        if (std::getline(f, line)) swscanf_s(line.c_str(), L"bar:%6x:%6x:%u", &bg, &fg, &night);
        paintBar(bg, fg, night != 0);
    }
    WINDOWPLACEMENT p{};
    std::ifstream saved(own / L"window.dat", std::ios::binary);
    if (saved.read((char*)&p, sizeof p) && p.length == sizeof p && MonitorFromRect(&p.rcNormalPosition, MONITOR_DEFAULTTONULL)) {
        if (p.showCmd == SW_SHOWMINIMIZED) p.showCmd = SW_SHOWNORMAL;
        SetWindowPlacement(window, &p);
    } else ShowWindow(window, show);
    if (!startService()) return 1;
    createView();

    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) { TranslateMessage(&m); DispatchMessageW(&m); }
    if (controller) controller->Close();
    // Closing the job ends the service. It keeps its data in files that survive that at any moment.
    if (job) CloseHandle(job);
    return (int)m.wParam;
}
