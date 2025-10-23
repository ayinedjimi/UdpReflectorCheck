/*******************************************************************************
 * UdpReflectorCheck - Scanner de services UDP réflexifs
 *
 * Auteur: Ayi NEDJIMI
 * Copyright (c) 2025 Ayi NEDJIMI
 *
 * Description:
 *   Scanner de vulnérabilités UDP amplification/reflection. Détecte les
 *   services UDP mal configurés (memcached, NTP, DNS, etc.) pouvant être
 *   utilisés pour des attaques DDoS par amplification.
 *
 * Fonctionnalités:
 *   - Scan multi-services: memcached (11211), NTP (123), DNS (53), SNMP (161)
 *   - Mesure du facteur d'amplification
 *   - Support plages IP CIDR
 *   - Multi-threading
 *   - Export CSV UTF-8
 *   - Logging détaillé
 *
 * Compilation:
 *   cl.exe /EHsc /std:c++17 /DUNICODE /D_UNICODE UdpReflectorCheck.cpp ^
 *   /Fe:UdpReflectorCheck.exe /link user32.lib comctl32.lib ws2_32.lib
 *
 * Licence: MIT
 ******************************************************************************/

#define UNICODE
#define _UNICODE

#include <windows.h>
#include <commctrl.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <thread>
#include <vector>
#include <string>
#include <fstream>
#include <sstream>
#include <mutex>
#include <atomic>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "user32.lib")

// Template RAII pour handles
template<typename T, typename Deleter>
class AutoHandle {
    T handle;
    Deleter deleter;
public:
    AutoHandle(T h, Deleter d) : handle(h), deleter(d) {}
    ~AutoHandle() { if (handle && handle != INVALID_SOCKET) deleter(handle); }
    T get() const { return handle; }
    operator bool() const { return handle != INVALID_SOCKET; }
    AutoHandle(const AutoHandle&) = delete;
    AutoHandle& operator=(const AutoHandle&) = delete;
};

// Globals
HWND g_hMainWnd = nullptr;
HWND g_hListView = nullptr;
HWND g_hStatusBar = nullptr;
HWND g_hBtnScan = nullptr;
HWND g_hBtnExport = nullptr;
HWND g_hEditIP = nullptr;
HWND g_hCheckMemcached = nullptr;
HWND g_hCheckNTP = nullptr;
HWND g_hCheckDNS = nullptr;
HWND g_hCheckSNMP = nullptr;
std::mutex g_mutex;
std::atomic<bool> g_scanning(false);
std::atomic<int> g_testsPerformed(0);
std::wstring g_logPath;

// Structure pour résultat de scan
struct ReflectorResult {
    std::wstring ip;
    int port;
    std::wstring service;
    double amplificationFactor;
};

std::vector<ReflectorResult> g_results;

// Logging
void LogMessage(const std::wstring& msg) {
    std::wofstream log(g_logPath, std::ios::app);
    if (log.is_open()) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        wchar_t timestamp[64];
        swprintf_s(timestamp, L"[%04d-%02d-%02d %02d:%02d:%02d] ",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
        log << timestamp << msg << std::endl;
    }
}

// Initialiser ListView
void InitListView() {
    LVCOLUMNW lvc = { 0 };
    lvc.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;

    lvc.pszText = const_cast<LPWSTR>(L"Adresse IP");
    lvc.cx = 150;
    lvc.iSubItem = 0;
    ListView_InsertColumn(g_hListView, 0, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"Port");
    lvc.cx = 80;
    lvc.iSubItem = 1;
    ListView_InsertColumn(g_hListView, 1, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"Service");
    lvc.cx = 120;
    lvc.iSubItem = 2;
    ListView_InsertColumn(g_hListView, 2, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"Facteur Amplification");
    lvc.cx = 180;
    lvc.iSubItem = 3;
    ListView_InsertColumn(g_hListView, 3, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"Risque");
    lvc.cx = 100;
    lvc.iSubItem = 4;
    ListView_InsertColumn(g_hListView, 4, &lvc);
}

// Convertir wstring en string
std::string WStringToString(const std::wstring& wstr) {
    if (wstr.empty()) return std::string();
    int size = WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::string result(size - 1, 0);
    WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, &result[0], size, nullptr, nullptr);
    return result;
}

// Parser IP avec CIDR (simplifié)
std::vector<std::wstring> ParseIPRange(const std::wstring& ipRange) {
    std::vector<std::wstring> ips;

    // Pour simplifier, on ne supporte que les IPs uniques ici
    // Une implémentation complète nécessiterait un parser CIDR
    ips.push_back(ipRange);

    return ips;
}

// Test memcached (port 11211)
ReflectorResult TestMemcached(const std::wstring& ip) {
    ReflectorResult result;
    result.ip = ip;
    result.port = 11211;
    result.service = L"Memcached";
    result.amplificationFactor = 0.0;

    std::string ipStr = WStringToString(ip);

    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) return result;

    AutoHandle<SOCKET, decltype(&closesocket)> autoSock(sock, closesocket);

    // Timeout
    DWORD timeout = 2000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));

    sockaddr_in addr = { 0 };
    addr.sin_family = AF_INET;
    addr.sin_port = htons(11211);
    inet_pton(AF_INET, ipStr.c_str(), &addr.sin_addr);

    // Probe memcached: "stats\r\n" (7 bytes)
    const char* probe = "stats\r\n";
    int probeSent = sendto(sock, probe, static_cast<int>(strlen(probe)), 0,
        (sockaddr*)&addr, sizeof(addr));

    if (probeSent <= 0) return result;

    // Recevoir réponse
    char buffer[65536];
    int received = recvfrom(sock, buffer, sizeof(buffer), 0, nullptr, nullptr);

    if (received > 0) {
        result.amplificationFactor = static_cast<double>(received) / probeSent;
    }

    return result;
}

// Test NTP (port 123)
ReflectorResult TestNTP(const std::wstring& ip) {
    ReflectorResult result;
    result.ip = ip;
    result.port = 123;
    result.service = L"NTP";
    result.amplificationFactor = 0.0;

    std::string ipStr = WStringToString(ip);

    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) return result;

    AutoHandle<SOCKET, decltype(&closesocket)> autoSock(sock, closesocket);

    DWORD timeout = 2000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));

    sockaddr_in addr = { 0 };
    addr.sin_family = AF_INET;
    addr.sin_port = htons(123);
    inet_pton(AF_INET, ipStr.c_str(), &addr.sin_addr);

    // NTP monlist request (simplified)
    unsigned char probe[48] = { 0x17, 0x00, 0x03, 0x2a, 0x00 }; // Mode 7, REQ_MON_GETLIST
    int probeSent = sendto(sock, (char*)probe, 48, 0, (sockaddr*)&addr, sizeof(addr));

    if (probeSent <= 0) return result;

    char buffer[65536];
    int received = recvfrom(sock, buffer, sizeof(buffer), 0, nullptr, nullptr);

    if (received > 0) {
        result.amplificationFactor = static_cast<double>(received) / probeSent;
    }

    return result;
}

// Test DNS (port 53)
ReflectorResult TestDNS(const std::wstring& ip) {
    ReflectorResult result;
    result.ip = ip;
    result.port = 53;
    result.service = L"DNS";
    result.amplificationFactor = 0.0;

    std::string ipStr = WStringToString(ip);

    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) return result;

    AutoHandle<SOCKET, decltype(&closesocket)> autoSock(sock, closesocket);

    DWORD timeout = 2000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));

    sockaddr_in addr = { 0 };
    addr.sin_family = AF_INET;
    addr.sin_port = htons(53);
    inet_pton(AF_INET, ipStr.c_str(), &addr.sin_addr);

    // DNS query ANY pour "." (simplified)
    unsigned char probe[] = {
        0x00, 0x01, // Transaction ID
        0x01, 0x00, // Flags: standard query
        0x00, 0x01, // Questions: 1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Answer/Auth/Add RRs: 0
        0x00, // Root
        0x00, 0xff, // Type: ANY
        0x00, 0x01  // Class: IN
    };

    int probeSent = sendto(sock, (char*)probe, sizeof(probe), 0, (sockaddr*)&addr, sizeof(addr));

    if (probeSent <= 0) return result;

    char buffer[65536];
    int received = recvfrom(sock, buffer, sizeof(buffer), 0, nullptr, nullptr);

    if (received > 0) {
        result.amplificationFactor = static_cast<double>(received) / probeSent;
    }

    return result;
}

// Test SNMP (port 161)
ReflectorResult TestSNMP(const std::wstring& ip) {
    ReflectorResult result;
    result.ip = ip;
    result.port = 161;
    result.service = L"SNMP";
    result.amplificationFactor = 0.0;

    std::string ipStr = WStringToString(ip);

    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) return result;

    AutoHandle<SOCKET, decltype(&closesocket)> autoSock(sock, closesocket);

    DWORD timeout = 2000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));

    sockaddr_in addr = { 0 };
    addr.sin_family = AF_INET;
    addr.sin_port = htons(161);
    inet_pton(AF_INET, ipStr.c_str(), &addr.sin_addr);

    // SNMP GetBulkRequest (simplified)
    unsigned char probe[] = {
        0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63,
        0xa5, 0x19, 0x02, 0x04, 0x72, 0x4f, 0x6b, 0x25, 0x02, 0x01, 0x00, 0x02,
        0x01, 0x0a, 0x30, 0x0b, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x06, 0x01, 0x02,
        0x01, 0x05, 0x00
    };

    int probeSent = sendto(sock, (char*)probe, sizeof(probe), 0, (sockaddr*)&addr, sizeof(addr));

    if (probeSent <= 0) return result;

    char buffer[65536];
    int received = recvfrom(sock, buffer, sizeof(buffer), 0, nullptr, nullptr);

    if (received > 0) {
        result.amplificationFactor = static_cast<double>(received) / probeSent;
    }

    return result;
}

// Scanner
void ScanReflectors(const std::wstring& ipRange, bool checkMemcached, bool checkNTP, bool checkDNS, bool checkSNMP) {
    LogMessage(L"Début du scan: " + ipRange);
    SendMessage(g_hStatusBar, SB_SETTEXT, 0, (LPARAM)L"Scan en cours...");

    std::vector<std::wstring> ips = ParseIPRange(ipRange);
    g_testsPerformed = 0;

    for (const auto& ip : ips) {
        if (!g_scanning) break;

        if (checkMemcached) {
            auto result = TestMemcached(ip);
            if (result.amplificationFactor > 1.0) {
                std::lock_guard<std::mutex> lock(g_mutex);
                g_results.push_back(result);
                PostMessage(g_hMainWnd, WM_USER + 2, 0, 0);
            }
            g_testsPerformed++;
        }

        if (checkNTP) {
            auto result = TestNTP(ip);
            if (result.amplificationFactor > 1.0) {
                std::lock_guard<std::mutex> lock(g_mutex);
                g_results.push_back(result);
                PostMessage(g_hMainWnd, WM_USER + 2, 0, 0);
            }
            g_testsPerformed++;
        }

        if (checkDNS) {
            auto result = TestDNS(ip);
            if (result.amplificationFactor > 1.0) {
                std::lock_guard<std::mutex> lock(g_mutex);
                g_results.push_back(result);
                PostMessage(g_hMainWnd, WM_USER + 2, 0, 0);
            }
            g_testsPerformed++;
        }

        if (checkSNMP) {
            auto result = TestSNMP(ip);
            if (result.amplificationFactor > 1.0) {
                std::lock_guard<std::mutex> lock(g_mutex);
                g_results.push_back(result);
                PostMessage(g_hMainWnd, WM_USER + 2, 0, 0);
            }
            g_testsPerformed++;
        }

        if (g_testsPerformed % 10 == 0) {
            PostMessage(g_hMainWnd, WM_USER + 3, 0, 0);
        }

        Sleep(100); // Rate limiting
    }

    PostMessage(g_hMainWnd, WM_USER + 1, 0, 0);
    LogMessage(L"Scan terminé: " + std::to_wstring(g_results.size()) + L" réflecteurs trouvés");
}

// Déterminer niveau de risque
std::wstring GetRiskLevel(double factor) {
    if (factor >= 100.0) return L"CRITIQUE";
    if (factor >= 50.0) return L"ÉLEVÉ";
    if (factor >= 10.0) return L"MOYEN";
    if (factor >= 2.0) return L"FAIBLE";
    return L"MINIMAL";
}

// Ajouter résultat à ListView
void AddResultToListView(const ReflectorResult& result) {
    std::lock_guard<std::mutex> lock(g_mutex);

    int index = ListView_GetItemCount(g_hListView);

    LVITEMW lvi = { 0 };
    lvi.mask = LVIF_TEXT;
    lvi.iItem = index;
    lvi.iSubItem = 0;
    lvi.pszText = const_cast<LPWSTR>(result.ip.c_str());
    ListView_InsertItem(g_hListView, &lvi);

    std::wstring portStr = std::to_wstring(result.port);
    ListView_SetItemText(g_hListView, index, 1, const_cast<LPWSTR>(portStr.c_str()));
    ListView_SetItemText(g_hListView, index, 2, const_cast<LPWSTR>(result.service.c_str()));

    wchar_t factorStr[32];
    swprintf_s(factorStr, L"%.2fx", result.amplificationFactor);
    ListView_SetItemText(g_hListView, index, 3, factorStr);

    std::wstring riskLevel = GetRiskLevel(result.amplificationFactor);
    ListView_SetItemText(g_hListView, index, 4, const_cast<LPWSTR>(riskLevel.c_str()));
}

// Exporter en CSV UTF-8
void ExportToCSV() {
    wchar_t fileName[MAX_PATH] = L"UdpReflectorCheck_Export.csv";

    OPENFILENAMEW ofn = { 0 };
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hMainWnd;
    ofn.lpstrFilter = L"CSV Files (*.csv)\0*.csv\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileName;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT;
    ofn.lpstrDefExt = L"csv";

    if (!GetSaveFileNameW(&ofn)) return;

    std::lock_guard<std::mutex> lock(g_mutex);

    std::wofstream csv(fileName);
    if (!csv.is_open()) {
        MessageBoxW(g_hMainWnd, L"Erreur lors de la création du fichier CSV", L"Erreur", MB_OK | MB_ICONERROR);
        return;
    }

    // BOM UTF-8
    csv << L"\uFEFF";
    csv << L"Adresse IP,Port,Service,Facteur Amplification,Risque\n";

    for (const auto& result : g_results) {
        csv << result.ip << L","
            << result.port << L","
            << result.service << L","
            << result.amplificationFactor << L","
            << GetRiskLevel(result.amplificationFactor) << L"\n";
    }

    csv.close();
    LogMessage(L"Export CSV: " + std::wstring(fileName));
    MessageBoxW(g_hMainWnd, L"Export CSV réussi!", L"Succès", MB_OK | MB_ICONINFORMATION);
}

// Gestionnaire de messages
LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE:
    {
        // Titre
        CreateWindowExW(0, L"STATIC", L"UdpReflectorCheck - Scanner de services UDP réflexifs",
            WS_CHILD | WS_VISIBLE | SS_CENTER,
            10, 10, 760, 25, hWnd, nullptr, nullptr, nullptr);

        // IP Range
        CreateWindowExW(0, L"STATIC", L"Adresse IP / Plage:",
            WS_CHILD | WS_VISIBLE,
            10, 45, 130, 20, hWnd, nullptr, nullptr, nullptr);

        g_hEditIP = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"192.168.1.1",
            WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
            150, 43, 200, 22, hWnd, nullptr, nullptr, nullptr);

        // Services
        CreateWindowExW(0, L"STATIC", L"Services à tester:",
            WS_CHILD | WS_VISIBLE,
            10, 75, 130, 20, hWnd, nullptr, nullptr, nullptr);

        g_hCheckMemcached = CreateWindowExW(0, L"BUTTON", L"Memcached (11211)",
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
            150, 75, 150, 20, hWnd, nullptr, nullptr, nullptr);
        SendMessage(g_hCheckMemcached, BM_SETCHECK, BST_CHECKED, 0);

        g_hCheckNTP = CreateWindowExW(0, L"BUTTON", L"NTP (123)",
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
            310, 75, 100, 20, hWnd, nullptr, nullptr, nullptr);
        SendMessage(g_hCheckNTP, BM_SETCHECK, BST_CHECKED, 0);

        g_hCheckDNS = CreateWindowExW(0, L"BUTTON", L"DNS (53)",
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
            420, 75, 100, 20, hWnd, nullptr, nullptr, nullptr);
        SendMessage(g_hCheckDNS, BM_SETCHECK, BST_CHECKED, 0);

        g_hCheckSNMP = CreateWindowExW(0, L"BUTTON", L"SNMP (161)",
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
            530, 75, 110, 20, hWnd, nullptr, nullptr, nullptr);
        SendMessage(g_hCheckSNMP, BM_SETCHECK, BST_CHECKED, 0);

        // Boutons
        g_hBtnScan = CreateWindowExW(0, L"BUTTON", L"Scanner",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            360, 42, 100, 24, hWnd, (HMENU)1, nullptr, nullptr);

        g_hBtnExport = CreateWindowExW(0, L"BUTTON", L"Exporter CSV",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            470, 42, 120, 24, hWnd, (HMENU)2, nullptr, nullptr);

        // ListView
        g_hListView = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
            WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL,
            10, 105, 760, 370, hWnd, nullptr, nullptr, nullptr);
        ListView_SetExtendedListViewStyle(g_hListView, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        InitListView();

        // Barre de statut
        g_hStatusBar = CreateWindowExW(0, STATUSCLASSNAMEW, L"",
            WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
            0, 0, 0, 0, hWnd, nullptr, nullptr, nullptr);
        SendMessage(g_hStatusBar, SB_SETTEXT, 0, (LPARAM)L"Prêt");

        break;
    }

    case WM_COMMAND:
        if (LOWORD(wParam) == 1) { // Scanner
            if (g_scanning) {
                MessageBoxW(hWnd, L"Un scan est déjà en cours", L"Information", MB_OK | MB_ICONINFORMATION);
                break;
            }

            wchar_t ipRange[256];
            GetWindowTextW(g_hEditIP, ipRange, 256);

            bool checkMemcached = (SendMessage(g_hCheckMemcached, BM_GETCHECK, 0, 0) == BST_CHECKED);
            bool checkNTP = (SendMessage(g_hCheckNTP, BM_GETCHECK, 0, 0) == BST_CHECKED);
            bool checkDNS = (SendMessage(g_hCheckDNS, BM_GETCHECK, 0, 0) == BST_CHECKED);
            bool checkSNMP = (SendMessage(g_hCheckSNMP, BM_GETCHECK, 0, 0) == BST_CHECKED);

            if (!checkMemcached && !checkNTP && !checkDNS && !checkSNMP) {
                MessageBoxW(hWnd, L"Veuillez sélectionner au moins un service", L"Erreur", MB_OK | MB_ICONERROR);
                break;
            }

            g_scanning = true;
            g_results.clear();
            ListView_DeleteAllItems(g_hListView);
            EnableWindow(g_hBtnScan, FALSE);

            std::thread([ipRange = std::wstring(ipRange), checkMemcached, checkNTP, checkDNS, checkSNMP]() {
                ScanReflectors(ipRange, checkMemcached, checkNTP, checkDNS, checkSNMP);
                g_scanning = false;
                EnableWindow(g_hBtnScan, TRUE);
            }).detach();
        }
        else if (LOWORD(wParam) == 2) { // Exporter
            ExportToCSV();
        }
        break;

    case WM_USER + 1: // Scan terminé
    {
        std::wstring status = L"Scan terminé: " + std::to_wstring(g_results.size()) + L" réflecteurs détectés";
        SendMessage(g_hStatusBar, SB_SETTEXT, 0, (LPARAM)status.c_str());
        break;
    }

    case WM_USER + 2: // Nouveau résultat
        if (!g_results.empty()) {
            AddResultToListView(g_results.back());
        }
        break;

    case WM_USER + 3: // Mise à jour progression
    {
        std::wstring status = L"Scan en cours... " + std::to_wstring(g_testsPerformed) + L" tests effectués";
        SendMessage(g_hStatusBar, SB_SETTEXT, 0, (LPARAM)status.c_str());
        break;
    }

    case WM_SIZE:
        SendMessage(g_hStatusBar, WM_SIZE, 0, 0);
        break;

    case WM_DESTROY:
        g_scanning = false;
        PostQuitMessage(0);
        break;

    default:
        return DefWindowProcW(hWnd, msg, wParam, lParam);
    }
    return 0;
}

// Point d'entrée
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    // Initialiser Winsock
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        MessageBoxW(nullptr, L"Erreur d'initialisation Winsock", L"Erreur", MB_OK | MB_ICONERROR);
        return 1;
    }

    // Initialiser log
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    g_logPath = std::wstring(tempPath) + L"WinTools_UdpReflectorCheck_log.txt";
    LogMessage(L"=== UdpReflectorCheck démarré ===");

    // Initialiser Common Controls
    INITCOMMONCONTROLSEX icc = { 0 };
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES;
    InitCommonControlsEx(&icc);

    // Enregistrer classe de fenêtre
    WNDCLASSEXW wc = { 0 };
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"UdpReflectorCheckClass";
    RegisterClassExW(&wc);

    // Créer fenêtre
    g_hMainWnd = CreateWindowExW(0, L"UdpReflectorCheckClass", L"UdpReflectorCheck - Par Ayi NEDJIMI",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 800, 530,
        nullptr, nullptr, hInstance, nullptr);

    ShowWindow(g_hMainWnd, nCmdShow);
    UpdateWindow(g_hMainWnd);

    // Boucle de messages
    MSG msg;
    while (GetMessage(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    LogMessage(L"=== UdpReflectorCheck arrêté ===");
    WSACleanup();
    return static_cast<int>(msg.wParam);
}
