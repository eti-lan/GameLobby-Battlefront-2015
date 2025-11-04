// Copyright BattleDash. All Rights Reserved.

#include <stdint.h>
#include <Render/Fonts/BattlefrontUIRegular.h>

#define _WINSOCKAPI_
#define CPPHTTPLIB_OPENSSL_SUPPORT
#define GLFW_EXPOSE_NATIVE_WIN32
#include <Windows.h>

#include "Libraries/Images/resource.h"

#include <imgui/imgui.h>
#include <imgui/imgui_impl_glfw.h>
#include <imgui/imgui_impl_opengl3.h>
//#include <tchar.h>

#include <stdio.h>
#if defined(IMGUI_IMPL_OPENGL_ES2)
    #include <GLES2/gl2.h>
#endif
#include <GLFW/glfw3.h>
#include <GLFW/glfw3native.h>

#include <cpp-httplib/httplib.h>
#include <experimental/thread_pool>

#include <filesystem>
#include <sstream>
#include <tlhelp32.h>
#include <psapi.h> // For GetProcessMemoryInfo

#if defined(_MSC_VER) && (_MSC_VER >= 1900) && !defined(IMGUI_DISABLE_WIN32_FUNCTIONS)
    #pragma comment(lib, "legacy_stdio_definitions")
#endif

bool autoInjectEnabled = true; // Enable auto inject by default
int processDetectedTime = -1;
int gameLoadedCheckTime = -1;

// Check if the game has finished loading by examining memory patterns
bool IsGameLoaded(DWORD pid) 
{
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (hProcess == NULL) return false;
    
    bool result = false;
    
    // First check: process has been running for at least 15 seconds
    FILETIME creationTime, exitTime, kernelTime, userTime;
    if (GetProcessTimes(hProcess, &creationTime, &exitTime, &kernelTime, &userTime))
    {
        FILETIME currentTime;
        GetSystemTimeAsFileTime(&currentTime);
        
        // Convert FILETIME to ULARGE_INTEGER for easier arithmetic
        ULARGE_INTEGER creation, current;
        creation.LowPart = creationTime.dwLowDateTime;
        creation.HighPart = creationTime.dwHighDateTime;
        current.LowPart = currentTime.dwLowDateTime;
        current.HighPart = currentTime.dwHighDateTime;
        
        // Check if game has been running for at least 15 seconds
        ULONGLONG diff = (current.QuadPart - creation.QuadPart) / 10000000ULL; // Convert to seconds
        
        if (diff >= 15) // Basic time check
        {
            // Second check: verify process is not just loading by checking memory usage stability
            PROCESS_MEMORY_COUNTERS memInfo;
            if (GetProcessMemoryInfo(hProcess, &memInfo, sizeof(memInfo)))
            {
                // If memory usage is reasonable (> 100MB), likely loaded
                if (memInfo.WorkingSetSize > 100 * 1024 * 1024) // 100MB
                {
                    result = true;
                }
            }
        }
    }
    
    CloseHandle(hProcess);
    return result;
}

static void GlfwErrorCallback(int error, const char* description)
{
    fprintf(stderr, "Glfw Error %d: %s\n", error, description);
}

httplib::SSLClient apiClient("kyber.gg");
std::experimental::thread_pool threadPool(4);
bool dllUpdating = false;

std::filesystem::path auricDllPath;

void DownloadDLL()
{
    dllUpdating = true;
    std::experimental::post(threadPool, [&]() {
        auto response = apiClient.Get("/api/downloads/distributions/stable/dll");
        if (response && response->status == 200)
        {
            std::ofstream out(auricDllPath, std::ios::binary);
            out.write(response->body.c_str(), response->body.size());
            out.close();
        }
        else
        {
            std::stringstream ss;
            ss << "Failed to download Auric.dll: " << std::to_string(response->status);
            MessageBoxA(NULL, ss.str().c_str(), "Auric Launcher", MB_OK);
        }
        dllUpdating = false;
    });
}

void InjectDLL()
{
    if (!std::filesystem::exists(auricDllPath))
    {
        DownloadDLL();
        return;
    }

    DWORD pid = 0;
    HANDLE hProc = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe = { 0 };
    pe.dwSize = sizeof(PROCESSENTRY32);
    if (Process32First(hProc, &pe))
    {
        do
        {
            if (strcmp(pe.szExeFile, "starwarsbattlefront.exe") == 0)
            {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32Next(hProc, &pe));
    }
    CloseHandle(hProc);

    if (pid == 0)
    {
        MessageBoxA(NULL, "Star Wars Battlefront is not running!", "Auric Launcher", MB_OK);
        return;
    }

    // Open the process
    hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (hProc == NULL)
    {
        MessageBoxA(NULL, "Failed to open starwarsbattlefront.exe", "Auric Launcher", MB_OK);
        return;
    }

    // Get the address of LoadLibraryA
    auto loadLibraryA = (LPVOID)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");
    if (loadLibraryA == NULL)
    {
        MessageBoxA(NULL, "Failed to get address of LoadLibraryA", "Auric Launcher", MB_OK);
        CloseHandle(hProc);
        return;
    }
    
    std::string file = auricDllPath.string();
    LPVOID remoteDLL = VirtualAllocEx(hProc, NULL, file.size() + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remoteDLL == NULL)
    {
        MessageBoxA(NULL, "Failed to allocate memory in starwarsbattlefront.exe", "Auric Launcher", MB_OK);
        CloseHandle(hProc);
        return;
    }

    if (!WriteProcessMemory(hProc, remoteDLL, file.c_str(), file.size() + 1, NULL))
    {
        MessageBoxA(NULL, "Failed to write memory in starwarsbattlefront.exe", "Auric Launcher", MB_OK);
        VirtualFreeEx(hProc, remoteDLL, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return;
    }

    HANDLE remoteThread = CreateRemoteThread(hProc, NULL, 0, (LPTHREAD_START_ROUTINE)loadLibraryA, remoteDLL, 0, NULL);
    if (remoteThread == NULL)
    {
        MessageBoxA(NULL, "Failed to create remote thread in starwarsbattlefront.exe", "Auric Launcher", MB_OK);
        VirtualFreeEx(hProc, remoteDLL, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return;
    }

    // Wait for injection to complete
    WaitForSingleObject(remoteThread, INFINITE);
    
    // Clean up
    VirtualFreeEx(hProc, remoteDLL, 0, MEM_RELEASE);
    CloseHandle(remoteThread);
    CloseHandle(hProc);
}
void LaunchGame()
{
    STARTUPINFO si = { sizeof(STARTUPINFO) };
    PROCESS_INFORMATION pi;
    std::string gamePath = "E:\\EA Games\\STAR WARS Battlefront\\starwarsbattlefront.exe"; // Update with actual path

    if (!CreateProcess(gamePath.c_str(), NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
    {
        MessageBoxA(NULL, "Failed to launch starwarsbattlefront.exe", "Auric Launcher", MB_OK);
    }
    else
    {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
}

std::filesystem::path GetDllPath()
{
    char exePath[MAX_PATH];
    if (GetModuleFileNameA(nullptr, exePath, MAX_PATH))
    {
        std::filesystem::path exeDirectory = std::filesystem::path(exePath).parent_path(); 
        return exeDirectory / "Auric.dll";                                                 
    }
    return std::filesystem::path();
}



int WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nShowCmd)
{
    glfwSetErrorCallback(GlfwErrorCallback);
    if (!glfwInit())
    {
        return 1;
    }

    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 0);

    GLFWwindow* window = glfwCreateWindow(500, 400, "Auric Launcher - ETI Edition", NULL, NULL);
    if (window == NULL)
    {
        return 1;
    }

    HICON hIcon = LoadIcon(GetModuleHandle(NULL), MAKEINTRESOURCE(IDI_MYICON));

    if (hIcon)
    {
        HWND hwnd = glfwGetWin32Window(window);
        // Set the big and small icon
        SendMessage(hwnd, WM_SETICON, ICON_BIG, (LPARAM)hIcon);
        SendMessage(hwnd, WM_SETICON, ICON_SMALL, (LPARAM)hIcon);
    }
    glfwMakeContextCurrent(window);
    glfwSwapInterval(1); // Enable vsync

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = NULL;

    ImGuiStyle& style = ImGui::GetStyle();

    style.Colors[ImGuiCol_Text] = ImVec4(1.00f, 1.00f, 1.00f, 1.00f);
    style.Colors[ImGuiCol_TextDisabled] = ImVec4(0.60f, 0.60f, 0.60f, 1.00f);

    style.Colors[ImGuiCol_WindowBg] = ImVec4(0.01f, 0.05f, 0.06f, 0.88f);
    style.Colors[ImGuiCol_ChildBg] = ImVec4(0.01f, 0.05f, 0.06f, 0.88f);

    style.Colors[ImGuiCol_PopupBg] = ImVec4(0.01f, 0.05f, 0.06f, 0.88f);

    style.Colors[ImGuiCol_Border] = ImVec4(0.471f, 0.510f, 0.529f, 1.00f);
    style.Colors[ImGuiCol_BorderShadow] = ImVec4(0.00f, 0.00f, 0.00f, 0.00f);

    style.Colors[ImGuiCol_FrameBg] = ImVec4(0.565f, 0.612f, 0.635f, 0.20f);
    style.Colors[ImGuiCol_FrameBgHovered] = ImVec4(0.851f, 0.612f, 0.027f, 1.00f);
    style.Colors[ImGuiCol_FrameBgActive] = ImVec4(0.851f, 0.612f, 0.027f, 1.00f);

    style.Colors[ImGuiCol_TitleBg] = ImVec4(0.01f, 0.01f, 0.05f, 1.00f);
    style.Colors[ImGuiCol_TitleBgActive] = ImVec4(0.851f, 0.612f, 0.027f, 1.00f);
    style.Colors[ImGuiCol_TitleBgCollapsed] = ImVec4(0.01f, 0.01f, 0.05f, 0.80f);

    style.Colors[ImGuiCol_MenuBarBg] = ImVec4(0.01f, 0.05f, 0.06f, 0.88f);

    style.Colors[ImGuiCol_ScrollbarBg] = ImVec4(0.01f, 0.05f, 0.06f, 0.00f);
    style.Colors[ImGuiCol_ScrollbarGrab] = ImVec4(0.85f, 0.85f, 0.85f, 1.00f);
    style.Colors[ImGuiCol_ScrollbarGrabHovered] = ImVec4(0.851f, 0.612f, 0.027f, 1.00f);
    style.Colors[ImGuiCol_ScrollbarGrabActive] = ImVec4(0.851f, 0.612f, 0.027f, 1.00f);

    style.Colors[ImGuiCol_CheckMark] = ImVec4(1.00f, 1.00f, 1.00f, 1.00f);

    style.Colors[ImGuiCol_SliderGrab] = ImVec4(1.00f, 1.00f, 1.00f, 1.00f);
    style.Colors[ImGuiCol_SliderGrabActive] = ImVec4(1.00f, 1.00f, 1.00f, 1.00f);

    style.Colors[ImGuiCol_Button] = ImVec4(0.565f, 0.612f, 0.635f, 0.20f);
    style.Colors[ImGuiCol_ButtonHovered] = ImVec4(0.851f, 0.612f, 0.027f, 1.00f);
    style.Colors[ImGuiCol_ButtonActive] = ImVec4(0.851f, 0.612f, 0.027f, 1.00f);

    style.Colors[ImGuiCol_Header] = ImVec4(0.95f, 0.68f, 0.04f, 1.00f);
    style.Colors[ImGuiCol_HeaderHovered] = ImVec4(0.851f, 0.612f, 0.027f, 1.00f);
    style.Colors[ImGuiCol_HeaderActive] = ImVec4(0.851f, 0.612f, 0.027f, 1.00f);

    style.Colors[ImGuiCol_Separator] = ImVec4(0.42f, 0.42f, 0.42f, 1.00f);
    style.Colors[ImGuiCol_SeparatorHovered] = ImVec4(0.851f, 0.612f, 0.027f, 1.00f);
    style.Colors[ImGuiCol_SeparatorActive] = ImVec4(0.851f, 0.612f, 0.027f, 1.00f);

    style.Colors[ImGuiCol_ResizeGrip] = ImVec4(1.00f, 1.00f, 1.00f, 0.10f);
    style.Colors[ImGuiCol_ResizeGripHovered] = ImVec4(0.78f, 0.82f, 1.00f, 0.60f);
    style.Colors[ImGuiCol_ResizeGripActive] = ImVec4(0.78f, 0.82f, 1.00f, 0.90f);

    style.Colors[ImGuiCol_Tab] = ImVec4(0.01f, 0.05f, 0.06f, 0.88f);
    style.Colors[ImGuiCol_TabHovered] = ImVec4(0.95f, 0.68f, 0.04f, 1.00f);
    style.Colors[ImGuiCol_TabActive] = ImVec4(0.95f, 0.68f, 0.04f, 1.00f);
    style.Colors[ImGuiCol_TabUnfocused] = ImVec4(0.28f, 0.28f, 0.57f, 0.82f);
    style.Colors[ImGuiCol_TabUnfocusedActive] = ImVec4(0.35f, 0.35f, 0.65f, 0.84f);

    style.Colors[ImGuiCol_PlotLines] = ImVec4(1.00f, 1.00f, 1.00f, 1.00f);
    style.Colors[ImGuiCol_PlotLinesHovered] = ImVec4(0.90f, 0.70f, 0.00f, 1.00f);
    style.Colors[ImGuiCol_PlotHistogram] = ImVec4(0.90f, 0.70f, 0.00f, 1.00f);
    style.Colors[ImGuiCol_PlotHistogramHovered] = ImVec4(1.00f, 0.60f, 0.00f, 1.00f);

    style.Colors[ImGuiCol_TableHeaderBg] = ImVec4(0.27f, 0.27f, 0.38f, 1.00f);
    style.Colors[ImGuiCol_TableBorderStrong] = ImVec4(0.31f, 0.31f, 0.45f, 1.00f);
    style.Colors[ImGuiCol_TableBorderLight] = ImVec4(0.26f, 0.26f, 0.28f, 1.00f);
    style.Colors[ImGuiCol_TableRowBg] = ImVec4(0.01f, 0.05f, 0.06f, 0.88f);
    style.Colors[ImGuiCol_TableRowBgAlt] = ImVec4(1.00f, 1.00f, 1.00f, 0.07f);

    style.Colors[ImGuiCol_TextSelectedBg] = ImVec4(0.851f, 0.612f, 0.027f, 0.80f);
    style.Colors[ImGuiCol_DragDropTarget] = ImVec4(1.00f, 1.00f, 0.00f, 0.90f);
    style.Colors[ImGuiCol_NavHighlight] = ImVec4(0.60f, 0.03f, 0.54f, 1.00f);

    style.Colors[ImGuiCol_NavWindowingHighlight] = ImVec4(1.00f, 1.00f, 1.00f, 0.70f);
    style.Colors[ImGuiCol_NavWindowingDimBg] = ImVec4(0.80f, 0.80f, 0.80f, 0.20f);

    style.Colors[ImGuiCol_ModalWindowDimBg] = ImVec4(0.20f, 0.20f, 0.20f, 0.35f);

    // Popup & Dropdown
    style.Colors[ImGuiCol_PopupBg] = ImVec4(0.01f, 0.05f, 0.06f, 0.79f);

    // Main
    style.WindowPadding = ImVec2(16.00f, 18.00f);
    style.FramePadding = ImVec2(12.00f, 8.00f);
    style.ItemSpacing = ImVec2(19.00f, 14.00f);
    style.ItemInnerSpacing = ImVec2(19.00f, 0.00f);
    style.TouchExtraPadding = ImVec2(0.00f, 0.00f);
    style.IndentSpacing = 20.00f;
    style.ScrollbarSize = 14.00f;
    style.GrabMinSize = 20.00f;

    // Borders
    style.WindowBorderSize = 0.0f;
    style.ChildBorderSize = 1.50f;
    style.PopupBorderSize = 1.50f;
    style.FrameBorderSize = 0.00f;
    style.TabBorderSize = 0.00f;

    // Rounding
    style.WindowRounding = 0.00f;
    style.ChildRounding = 6.00f;
    style.FrameRounding = 3.50f;
    style.PopupRounding = 6.00f;
    style.ScrollbarRounding = 6.00f;
    style.GrabRounding = 3.50f;
    style.TabRounding = 6.00f;

    // Alignment
    style.WindowTitleAlign = ImVec2(0.00f, 0.50f);
    style.WindowMenuButtonPosition = ImGuiDir_None;
    style.ColorButtonPosition = ImGuiDir_Right;
    style.ButtonTextAlign = ImVec2(0.50f, 0.50f);
    style.SelectableTextAlign = ImVec2(0.00f, 0.00f);

    // Safe Area Padding
    style.DisplaySafeAreaPadding = ImVec2(3.00f, 3.00f);

    ImFontConfig font_cfg;
    font_cfg.FontDataOwnedByAtlas = false;
    io.Fonts->AddFontFromMemoryTTF(const_cast<uint8_t*>(s_BattlefrontUI_Regular_ttf), sizeof(s_BattlefrontUI_Regular_ttf), 17.f, &font_cfg);

    ImGui_ImplGlfw_InitForOpenGL(window, true);
    ImGui_ImplOpenGL3_Init("#version 130");

    ImVec4 clear_color = ImVec4(0.45f, 0.55f, 0.60f, 1.00f);

    //DownloadDLL();
    auricDllPath = GetDllPath();
    std::string auricDllPathStr = auricDllPath.u8string();

    while (!glfwWindowShouldClose(window))
    {
        glfwPollEvents();

        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplGlfw_NewFrame();
        ImGui::NewFrame();

        // Auto Inject Logic
        if (autoInjectEnabled)
        {
            static int lastAttemptTime = 0;
            int currentTime = static_cast<int>(glfwGetTime());

            // Check every 2 seconds to avoid spamming process checks
            if (currentTime - lastAttemptTime >= 2)
            {
                lastAttemptTime = currentTime;

                if (processDetectedTime == -1) // Process not yet detected
                {
                    DWORD pid = 0;
                    HANDLE hProc = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                    PROCESSENTRY32 pe = { 0 };
                    pe.dwSize = sizeof(PROCESSENTRY32);
                    if (Process32First(hProc, &pe))
                    {
                        do
                        {
                            if (strcmp(pe.szExeFile, "starwarsbattlefront.exe") == 0)
                            {
                                pid = pe.th32ProcessID;
                                processDetectedTime = currentTime; // Mark the detection time
                                break;
                            }
                        } while (Process32Next(hProc, &pe));
                    }
                    CloseHandle(hProc);
                }
                else if (gameLoadedCheckTime == -1) // Process detected, now check if game is loaded
                {
                    DWORD pid = 0;
                    HANDLE hProc = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                    PROCESSENTRY32 pe = { 0 };
                    pe.dwSize = sizeof(PROCESSENTRY32);
                    if (Process32First(hProc, &pe))
                    {
                        do
                        {
                            if (strcmp(pe.szExeFile, "starwarsbattlefront.exe") == 0)
                            {
                                pid = pe.th32ProcessID;
                                break;
                            }
                        } while (Process32Next(hProc, &pe));
                    }
                    CloseHandle(hProc);
                    
                    if (pid > 0 && IsGameLoaded(pid))
                    {
                        gameLoadedCheckTime = currentTime;
                    }
                }
                else if (currentTime - gameLoadedCheckTime >= 2) // Game is loaded, wait 2 more seconds then inject
                {
                    InjectDLL();               // Inject the DLL
                    autoInjectEnabled = false; // Disable Auto Inject after success
                    processDetectedTime = -1;  // Reset detection time
                    gameLoadedCheckTime = -1;  // Reset game loaded check time
                }
            }
        }

        // ImGui UI
        ImGui::SetNextWindowSize(io.DisplaySize);
        ImGui::SetNextWindowPos(ImVec2(0, 0));

        ImGui::Begin("Auric Launcher", NULL, ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_AlwaysAutoResize);
        
        // Title and separator
        ImGui::PushFont(io.Fonts->Fonts[0]); // Use the first font (should be larger)
        ImGui::Text("Auric Auto-Launcher");
        ImGui::PopFont();
        ImGui::Separator();
        
        // Show status based on current state
        if (autoInjectEnabled)
        {
            if (processDetectedTime == -1)
            {
                ImGui::TextColored(ImVec4(1.0f, 1.0f, 0.0f, 1.0f), "Status: Waiting for Star Wars Battlefront...");
                ImGui::Text("Please launch Star Wars Battlefront (2015) to continue.");
                ImGui::Text("The launcher will automatically inject when the game is fully loaded.");
                
                // Manual injection option if auto isn't working
                ImGui::Separator();
                if (ImGui::Button("Manual Inject (if auto-detection fails)"))
                {
                    InjectDLL();
                    if (processDetectedTime == -1) // If injection succeeded, disable auto
                    {
                        autoInjectEnabled = false;
                    }
                }
            }
            else if (gameLoadedCheckTime == -1)
            {
                ImGui::TextColored(ImVec4(1.0f, 0.5f, 0.0f, 1.0f), "Status: Game detected, waiting for full load...");
                ImGui::Text("Game process found, checking if fully loaded...");
                
                // Simple loading animation
                static float progress = 0.0f;
                progress += 0.02f;
                if (progress > 1.0f) progress = 0.0f;
                ImGui::ProgressBar(progress, ImVec2(-1.0f, 0.0f), "Loading...");
                
                // Manual override option
                ImGui::Separator();
                if (ImGui::Button("Inject Now (skip loading check)"))
                {
                    InjectDLL();
                    autoInjectEnabled = false;
                }
            }
            else
            {
                ImGui::TextColored(ImVec4(0.0f, 1.0f, 1.0f, 1.0f), "Status: Game loaded, injecting Auric...");
                ImGui::Text("Injection in progress...");
                ImGui::ProgressBar(1.0f, ImVec2(-1.0f, 0.0f), "Injecting...");
            }
        }
        else
        {
            ImGui::TextColored(ImVec4(0.0f, 1.0f, 0.0f, 1.0f), "? Auric successfully injected!");
            ImGui::Separator();
            ImGui::Text("Open the Auric interface by pressing INSERT in-game.");
            ImGui::Text("You can now close this launcher.");
            
            if (ImGui::Button("Close Launcher"))
            {
                glfwSetWindowShouldClose(window, true);
            }
            
            ImGui::SameLine();
            if (ImGui::Button("Inject Again"))
            {
                InjectDLL();
            }
        }
        
        ImGui::Separator();
        
        // Technical information (collapsible)
        if (ImGui::CollapsingHeader("Technical Information"))
        {
            ImGui::Text("DLL Path: %s", auricDllPathStr.c_str());
            ImGui::Text("DLL Exists: %s", std::filesystem::exists(auricDllPath) ? "Yes" : "No");
            ImGui::Text("Process Detection: %s", processDetectedTime != -1 ? "Found" : "Not Found");
            if (gameLoadedCheckTime != -1)
            {
                ImGui::Text("Game Load Status: Ready for injection");
            }
        }

        // FPS Display
        ImGui::Separator();
        ImGui::Text("%.1f FPS (%.3f ms/frame)", ImGui::GetIO().Framerate, 1000.0f / ImGui::GetIO().Framerate);
        ImGui::End();

        ImGui::Render();
        int display_w, display_h;
        glfwGetFramebufferSize(window, &display_w, &display_h);
        glViewport(0, 0, display_w, display_h);
        glClearColor(clear_color.x * clear_color.w, clear_color.y * clear_color.w, clear_color.z * clear_color.w, clear_color.w);
        glClear(GL_COLOR_BUFFER_BIT);
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());

        glfwSwapBuffers(window);
    }

    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplGlfw_Shutdown();
    ImGui::DestroyContext();

    glfwDestroyWindow(window);
    glfwTerminate();

    return 0;
}


// glClearColor(clear_color.x * clear_color.w, clear_color.y * clear_color.w, clear_color.z * clear_color.w, clear_color.w);