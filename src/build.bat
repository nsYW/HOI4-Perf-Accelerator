@echo off
setlocal

REM Auto-detect MSVC x64 toolchain if cl.exe is not already in PATH
where cl >nul 2>&1
if not errorlevel 1 goto :have_cl

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto :no_cl

set "VS_PATH="
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -prerelease -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VS_PATH=%%i"
if not defined VS_PATH goto :no_cl
if not exist "%VS_PATH%\VC\Auxiliary\Build\vcvars64.bat" goto :no_cl

call "%VS_PATH%\VC\Auxiliary\Build\vcvars64.bat" >nul
where cl >nul 2>&1
if not errorlevel 1 goto :have_cl

:no_cl
echo [ERROR] MSVC x64 compiler ^(cl.exe^) not found. Run from "x64 Native Tools Command Prompt for VS" or install Visual Studio C++ Build Tools.
exit /b 1

:have_cl
pushd "%~dp0"
if not exist "build" mkdir "build"

chcp 65001 >nul 2>&1
set "VSLANG=1033"

set "PDX_PGO_MODE=OFF"
if /i "%~1"=="pgo-gen" set "PDX_PGO_MODE=GEN"
if /i "%~1"=="pgo-opt" set "PDX_PGO_MODE=USE"
if /i "%~1"=="pgo-use" set "PDX_PGO_MODE=USE"

set "CMAKE_GEN=NMake Makefiles"
where ninja >nul 2>&1
if not errorlevel 1 set "CMAKE_GEN=Ninja"

echo [1/2] Configuring HOI4 Thin-Layer + 4-SDK CMake build ^(Generator: %CMAKE_GEN%, PGO: %PDX_PGO_MODE%^) ...
cmake -S ".." -B "build\cmake" -G "%CMAKE_GEN%" ^
    -DCMAKE_BUILD_TYPE=Release ^
    -DPDX_PGO_MODE=%PDX_PGO_MODE%
if errorlevel 1 (popd & exit /b 1)

echo [2/2] Building hoi4_perf_accel.dll + test_hoi4_offline.exe ...
cmake --build "build\cmake" --parallel
if errorlevel 1 (popd & exit /b 1)

popd
echo [DONE] Built build\hoi4_perf_accel.dll and build\test_hoi4_offline.exe
endlocal
