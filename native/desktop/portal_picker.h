#pragma once

#include <filesystem>

namespace raven {

// Serves raven-picker.exe natively through org.freedesktop.portal.FileChooser over the session D-Bus.
// Returns true when the dialog was handled (accepted or cancelled) and the answer was written to stdout;
// returns false when the system portal is unavailable or not applicable (having restored stdin so the
// built-in Win32 raven-picker.exe can run as a fallback).
bool run_portal_picker(const std::filesystem::path &prefix_root);

}
