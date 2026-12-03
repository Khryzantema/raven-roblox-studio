#include "portal_picker.h"

#include "../nt/paths.h"
#include "../nt/prefix.h"
#include "../nt/sandbox.h"
#include "../nt/text.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <filesystem>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace raven {

namespace {

// Must match native/guest/raven-shell/shell.h (fixed-width types, identical layout on 32-bit and 64-bit).
constexpr size_t picker_max_filters = 32;
constexpr size_t picker_max_results = 64;
constexpr size_t picker_max_checks = 4;
constexpr size_t picker_max_path = 260;

constexpr uint32_t fos_pick_folders = 0x20U;
constexpr uint32_t fos_allow_multiselect = 0x200U;

struct PickerFilter {
	char16_t name[64];
	char16_t spec[256];
};

struct PickerCheck {
	uint32_t id;
	uint32_t checked;
	char16_t label[64];
};

struct PickerState {
	uint32_t save;
	uint32_t options;
	char16_t title[128];
	char16_t ok_label[32];
	char16_t name_label[32];
	PickerFilter filters[picker_max_filters];
	uint32_t filter_count;
	uint32_t filter_index;
	char16_t dir[picker_max_path];
	char16_t name[picker_max_path];
	char16_t defext[16];
	char16_t result[picker_max_path];
	char16_t results[picker_max_results][picker_max_path];
	uint32_t result_count;
	uint32_t has_result;
	uint32_t writable;
	PickerCheck checks[picker_max_checks];
	uint32_t check_count;
};

bool read_all(int fd, void *data, size_t size)
{
	auto *out = static_cast<uint8_t *>(data);
	size_t done = 0;
	while (done < size) {
		const ssize_t got = ::read(fd, out + done, size - done);
		if (got < 0) {
			if (errno == EINTR)
				continue;
			return false;
		}
		if (got == 0)
			return false;
		done += size_t(got);
	}
	return true;
}

bool write_all(int fd, const void *data, size_t size)
{
	const auto *in = static_cast<const uint8_t *>(data);
	size_t done = 0;
	while (done < size) {
		const ssize_t sent = ::write(fd, in + done, size - done);
		if (sent < 0) {
			if (errno == EINTR)
				continue;
			return false;
		}
		if (sent == 0)
			return false;
		done += size_t(sent);
	}
	return true;
}

bool restore_stdin(const void *data, size_t size)
{
	int fds[2]{-1, -1};
	if (::pipe(fds) != 0)
		return false;
	const bool ok = write_all(fds[1], data, size);
	::close(fds[1]);
	if (!ok) {
		::close(fds[0]);
		return false;
	}
	const bool duped = ::dup2(fds[0], STDIN_FILENO) >= 0;
	::close(fds[0]);
	return duped;
}

std::u16string read_u16(const char16_t *buffer, size_t capacity)
{
	size_t length = 0;
	while (length < capacity && buffer[length] != 0)
		++length;
	return std::u16string(buffer, length);
}

void write_u16(char16_t *buffer, size_t capacity, std::u16string_view text)
{
	if (!capacity)
		return;
	const size_t count = std::min(text.size(), capacity - 1);
	if (count)
		std::memcpy(buffer, text.data(), count * sizeof(char16_t));
	buffer[count] = 0;
}

bool runtime_panel(std::u16string_view program)
{
	std::u16string lower(program);
	for (auto &character : lower)
		if (character >= u'A' && character <= u'Z')
			character = char16_t(character - u'A' + u'a');
	return lower == u"c:\\windows\\system32\\control.exe" || lower == u"c:\\windows\\syswow64\\control.exe";
}

// Minimal dynamic bindings to libdbus-1.so.3 (no extra build-time dependency).
struct DBusConnection;
struct DBusMessage;

struct DBusError {
	const char *name;
	const char *message;
	unsigned int dummy1 : 1;
	unsigned int dummy2 : 1;
	unsigned int dummy3 : 1;
	unsigned int dummy4 : 1;
	unsigned int dummy5 : 1;
	void *padding1;
};

struct DBusMessageIter {
	void *dummy1;
	void *dummy2;
	uint32_t dummy3;
	int dummy4;
	int dummy5;
	int dummy6;
	int dummy7;
	int dummy8;
	int dummy9;
	int dummy10;
	int dummy11;
	int pad1;
	void *pad2;
	void *pad3;
	uint64_t guard[8];
};

constexpr int dbus_bus_session = 0;
constexpr int dbus_type_invalid = 0;
constexpr int dbus_type_byte = 'y';
constexpr int dbus_type_boolean = 'b';
constexpr int dbus_type_uint32 = 'u';
constexpr int dbus_type_string = 's';
constexpr int dbus_type_object_path = 'o';
constexpr int dbus_type_array = 'a';
constexpr int dbus_type_variant = 'v';
constexpr int dbus_type_struct = 'r';
constexpr int dbus_type_dict_entry = 'e';

struct DBusApi {
	void *handle = nullptr;
	void (*error_init)(DBusError *) = nullptr;
	void (*error_free)(DBusError *) = nullptr;
	uint32_t (*error_is_set)(const DBusError *) = nullptr;
	DBusConnection *(*bus_get_private)(int, DBusError *) = nullptr;
	const char *(*bus_get_unique_name)(DBusConnection *) = nullptr;
	void (*bus_add_match)(DBusConnection *, const char *, DBusError *) = nullptr;
	void (*connection_set_exit_on_disconnect)(DBusConnection *, uint32_t) = nullptr;
	DBusMessage *(*connection_send_with_reply_and_block)(DBusConnection *, DBusMessage *, int, DBusError *) = nullptr;
	uint32_t (*connection_read_write)(DBusConnection *, int) = nullptr;
	DBusMessage *(*connection_pop_message)(DBusConnection *) = nullptr;
	void (*connection_close)(DBusConnection *) = nullptr;
	void (*connection_unref)(DBusConnection *) = nullptr;
	DBusMessage *(*message_new_method_call)(const char *, const char *, const char *, const char *) = nullptr;
	void (*message_unref)(DBusMessage *) = nullptr;
	uint32_t (*message_is_signal)(DBusMessage *, const char *, const char *) = nullptr;
	const char *(*message_get_path)(DBusMessage *) = nullptr;
	uint32_t (*message_iter_init)(DBusMessage *, DBusMessageIter *) = nullptr;
	void (*message_iter_init_append)(DBusMessage *, DBusMessageIter *) = nullptr;
	uint32_t (*message_iter_open_container)(DBusMessageIter *, int, const char *, DBusMessageIter *) = nullptr;
	uint32_t (*message_iter_close_container)(DBusMessageIter *, DBusMessageIter *) = nullptr;
	uint32_t (*message_iter_append_basic)(DBusMessageIter *, int, const void *) = nullptr;
	uint32_t (*message_iter_append_fixed_array)(DBusMessageIter *, int, const void *, int) = nullptr;
	int (*message_iter_get_arg_type)(DBusMessageIter *) = nullptr;
	uint32_t (*message_iter_next)(DBusMessageIter *) = nullptr;
	void (*message_iter_recurse)(DBusMessageIter *, DBusMessageIter *) = nullptr;
	void (*message_iter_get_basic)(DBusMessageIter *, void *) = nullptr;

	bool load()
	{
		handle = ::dlopen("libdbus-1.so.3", RTLD_LAZY | RTLD_LOCAL);
		if (!handle)
			return false;
		const auto sym = [&](auto &fn, const char *name) {
			fn = reinterpret_cast<std::remove_reference_t<decltype(fn)>>(::dlsym(handle, name));
			return fn != nullptr;
		};
		return sym(error_init, "dbus_error_init") &&
			sym(error_free, "dbus_error_free") &&
			sym(error_is_set, "dbus_error_is_set") &&
			sym(bus_get_private, "dbus_bus_get_private") &&
			sym(bus_get_unique_name, "dbus_bus_get_unique_name") &&
			sym(bus_add_match, "dbus_bus_add_match") &&
			sym(connection_set_exit_on_disconnect, "dbus_connection_set_exit_on_disconnect") &&
			sym(connection_send_with_reply_and_block, "dbus_connection_send_with_reply_and_block") &&
			sym(connection_read_write, "dbus_connection_read_write") &&
			sym(connection_pop_message, "dbus_connection_pop_message") &&
			sym(connection_close, "dbus_connection_close") &&
			sym(connection_unref, "dbus_connection_unref") &&
			sym(message_new_method_call, "dbus_message_new_method_call") &&
			sym(message_unref, "dbus_message_unref") &&
			sym(message_is_signal, "dbus_message_is_signal") &&
			sym(message_get_path, "dbus_message_get_path") &&
			sym(message_iter_init, "dbus_message_iter_init") &&
			sym(message_iter_init_append, "dbus_message_iter_init_append") &&
			sym(message_iter_open_container, "dbus_message_iter_open_container") &&
			sym(message_iter_close_container, "dbus_message_iter_close_container") &&
			sym(message_iter_append_basic, "dbus_message_iter_append_basic") &&
			sym(message_iter_append_fixed_array, "dbus_message_iter_append_fixed_array") &&
			sym(message_iter_get_arg_type, "dbus_message_iter_get_arg_type") &&
			sym(message_iter_next, "dbus_message_iter_next") &&
			sym(message_iter_recurse, "dbus_message_iter_recurse") &&
			sym(message_iter_get_basic, "dbus_message_iter_get_basic");
	}

	~DBusApi()
	{
		if (handle)
			::dlclose(handle);
	}
};

struct PortalFilter {
	std::string name;
	std::vector<std::string> patterns;
	uint32_t original_index = 1; // 1-based
};

std::string trim_ascii(std::string_view text)
{
	while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front())))
		text.remove_prefix(1);
	while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back())))
		text.remove_suffix(1);
	return std::string(text);
}

std::vector<PortalFilter> build_filters(const PickerState &state)
{
	std::vector<PortalFilter> out;
	const uint32_t count = std::min<uint32_t>(state.filter_count, picker_max_filters);
	for (uint32_t i = 0; i < count; ++i) {
		std::string name = to_utf8(read_u16(state.filters[i].name, 64));
		const std::string spec = to_utf8(read_u16(state.filters[i].spec, 256));
		PortalFilter filter;
		filter.name = name.empty() ? spec : name;
		filter.original_index = i + 1;
		size_t start = 0;
		while (start <= spec.size()) {
			const size_t sep = spec.find(';', start);
			std::string pat = trim_ascii(sep == std::string::npos ? std::string_view(spec).substr(start) : std::string_view(spec).substr(start, sep - start));
			if (pat == "*.*")
				pat = "*";
			if (!pat.empty())
				filter.patterns.push_back(std::move(pat));
			if (sep == std::string::npos)
				break;
			start = sep + 1;
		}
		if (!filter.patterns.empty())
			out.push_back(std::move(filter));
	}
	return out;
}

void append_dict_string(const DBusApi &dbus, DBusMessageIter &dict, const char *key, const std::string &value)
{
	DBusMessageIter entry{}, variant{};
	const char *val = value.c_str();
	dbus.message_iter_open_container(&dict, dbus_type_dict_entry, nullptr, &entry);
	dbus.message_iter_append_basic(&entry, dbus_type_string, &key);
	dbus.message_iter_open_container(&entry, dbus_type_variant, "s", &variant);
	dbus.message_iter_append_basic(&variant, dbus_type_string, &val);
	dbus.message_iter_close_container(&entry, &variant);
	dbus.message_iter_close_container(&dict, &entry);
}

void append_dict_bool(const DBusApi &dbus, DBusMessageIter &dict, const char *key, bool value)
{
	DBusMessageIter entry{}, variant{};
	const uint32_t val = value ? 1 : 0;
	dbus.message_iter_open_container(&dict, dbus_type_dict_entry, nullptr, &entry);
	dbus.message_iter_append_basic(&entry, dbus_type_string, &key);
	dbus.message_iter_open_container(&entry, dbus_type_variant, "b", &variant);
	dbus.message_iter_append_basic(&variant, dbus_type_boolean, &val);
	dbus.message_iter_close_container(&entry, &variant);
	dbus.message_iter_close_container(&dict, &entry);
}

void append_dict_byte_path(const DBusApi &dbus, DBusMessageIter &dict, const char *key, const std::string &path)
{
	DBusMessageIter entry{}, variant{}, array{};
	const uint8_t *bytes = reinterpret_cast<const uint8_t *>(path.c_str());
	dbus.message_iter_open_container(&dict, dbus_type_dict_entry, nullptr, &entry);
	dbus.message_iter_append_basic(&entry, dbus_type_string, &key);
	dbus.message_iter_open_container(&entry, dbus_type_variant, "ay", &variant);
	dbus.message_iter_open_container(&variant, dbus_type_array, "y", &array);
	dbus.message_iter_append_fixed_array(&array, dbus_type_byte, &bytes, int(path.size() + 1));
	dbus.message_iter_close_container(&variant, &array);
	dbus.message_iter_close_container(&entry, &variant);
	dbus.message_iter_close_container(&dict, &entry);
}

void append_filter_struct(const DBusApi &dbus, DBusMessageIter &parent, const PortalFilter &filter)
{
	DBusMessageIter s{}, rules{};
	const char *name = filter.name.c_str();
	dbus.message_iter_open_container(&parent, dbus_type_struct, nullptr, &s);
	dbus.message_iter_append_basic(&s, dbus_type_string, &name);
	dbus.message_iter_open_container(&s, dbus_type_array, "(us)", &rules);
	for (const auto &pattern : filter.patterns) {
		DBusMessageIter rule{};
		const uint32_t kind = 0; // glob pattern
		const char *pat = pattern.c_str();
		dbus.message_iter_open_container(&rules, dbus_type_struct, nullptr, &rule);
		dbus.message_iter_append_basic(&rule, dbus_type_uint32, &kind);
		dbus.message_iter_append_basic(&rule, dbus_type_string, &pat);
		dbus.message_iter_close_container(&rules, &rule);
	}
	dbus.message_iter_close_container(&s, &rules);
	dbus.message_iter_close_container(&parent, &s);
}

std::string decode_file_uri(std::string_view uri)
{
	constexpr std::string_view scheme = "file://";
	if (!uri.starts_with(scheme))
		return {};
	uri.remove_prefix(scheme.size());
	if (uri.starts_with("localhost/"))
		uri.remove_prefix(9);
	if (uri.empty() || uri.front() != '/')
		return {};
	std::string out;
	out.reserve(uri.size());
	const auto hex = [](char c) -> int {
		if (c >= '0' && c <= '9') return c - '0';
		if (c >= 'a' && c <= 'f') return c - 'a' + 10;
		if (c >= 'A' && c <= 'F') return c - 'A' + 10;
		return -1;
	};
	for (size_t i = 0; i < uri.size(); ++i) {
		if (uri[i] == '%' && i + 2 < uri.size()) {
			const int hi = hex(uri[i + 1]), lo = hex(uri[i + 2]);
			if (hi >= 0 && lo >= 0) {
				out.push_back(char((hi << 4) | lo));
				i += 2;
				continue;
			}
		}
		out.push_back(uri[i]);
	}
	return out;
}

std::string default_extension(const PickerState &state)
{
	std::string ext = to_utf8(read_u16(state.defext, 16));
	if (!ext.empty()) {
		if (ext.front() == '.')
			ext.erase(ext.begin());
		return ext;
	}
	const uint32_t count = std::min<uint32_t>(state.filter_count, picker_max_filters);
	if (count && state.filter_index >= 1 && state.filter_index <= count) {
		const std::string spec = to_utf8(read_u16(state.filters[state.filter_index - 1].spec, 256));
		if (spec.size() > 2 && spec[0] == '*' && spec[1] == '.' && spec[2] != '*' && spec[2] != '?') {
			size_t end = 2;
			while (end < spec.size() && spec[end] != ';' && spec[end] != '*' && spec[end] != '?')
				++end;
			return spec.substr(2, end - 2);
		}
	}
	return {};
}

enum class PortalOutcome { unavailable, cancelled, accepted };

PortalOutcome invoke_file_chooser(const PickerState &state, const std::string &initial_folder,
	const std::vector<PortalFilter> &filters, std::vector<std::string> &chosen_paths, std::string &chosen_filter_name)
{
	DBusApi dbus;
	if (!dbus.load())
		return PortalOutcome::unavailable;

	DBusError err{};
	dbus.error_init(&err);
	DBusConnection *conn = dbus.bus_get_private(dbus_bus_session, &err);
	if (!conn || dbus.error_is_set(&err)) {
		dbus.error_free(&err);
		if (conn) {
			dbus.connection_close(conn);
			dbus.connection_unref(conn);
		}
		return PortalOutcome::unavailable;
	}
	dbus.connection_set_exit_on_disconnect(conn, 0);

	const auto cleanup_conn = [&] {
		dbus.connection_close(conn);
		dbus.connection_unref(conn);
	};

	const char *unique = dbus.bus_get_unique_name(conn);
	if (!unique || !*unique) {
		cleanup_conn();
		return PortalOutcome::unavailable;
	}
	std::string sender(unique);
	if (!sender.empty() && sender.front() == ':')
		sender.erase(sender.begin());
	std::replace(sender.begin(), sender.end(), '.', '_');

	const std::string token = "raven_" + std::to_string(::getpid());
	std::string request_path = "/org/freedesktop/portal/desktop/request/" + sender + "/" + token;

	const auto add_match = [&](const std::string &path) {
		const std::string rule =
			"type='signal',sender='org.freedesktop.portal.Desktop',"
			"interface='org.freedesktop.portal.Request',member='Response',path='" + path + "'";
		dbus.error_init(&err);
		dbus.bus_add_match(conn, rule.c_str(), &err);
		dbus.error_free(&err);
	};
	add_match(request_path);

	const bool folders = (state.options & fos_pick_folders) != 0;
	const bool save = state.save != 0 && !folders;
	const bool multiple = !save && (state.options & fos_allow_multiselect) != 0;

	const char *method = save ? "SaveFile" : "OpenFile";
	DBusMessage *call = dbus.message_new_method_call(
		"org.freedesktop.portal.Desktop",
		"/org/freedesktop/portal/desktop",
		"org.freedesktop.portal.FileChooser",
		method);
	if (!call) {
		cleanup_conn();
		return PortalOutcome::unavailable;
	}

	std::string title = to_utf8(read_u16(state.title, 128));
	if (title.empty())
		title = folders ? "Select Folder" : save ? "Save As" : "Open";

	DBusMessageIter args{}, dict{};
	dbus.message_iter_init_append(call, &args);
	const char *parent_window = "";
	const char *title_cstr = title.c_str();
	dbus.message_iter_append_basic(&args, dbus_type_string, &parent_window);
	dbus.message_iter_append_basic(&args, dbus_type_string, &title_cstr);
	dbus.message_iter_open_container(&args, dbus_type_array, "{sv}", &dict);

	append_dict_string(dbus, dict, "handle_token", token);
	append_dict_bool(dbus, dict, "modal", true);
	if (!save) {
		append_dict_bool(dbus, dict, "multiple", multiple);
		append_dict_bool(dbus, dict, "directory", folders);
	}

	const std::string ok_label = to_utf8(read_u16(state.ok_label, 32));
	if (!ok_label.empty())
		append_dict_string(dbus, dict, "accept_label", ok_label);

	if (save) {
		std::string name = to_utf8(read_u16(state.name, picker_max_path));
		if (const size_t slash = name.find_last_of("\\/"); slash != std::string::npos)
			name = name.substr(slash + 1);
		if (!name.empty())
			append_dict_string(dbus, dict, "current_name", name);
	}

	if (!initial_folder.empty())
		append_dict_byte_path(dbus, dict, "current_folder", initial_folder);

	if (!folders && !filters.empty()) {
		DBusMessageIter entry{}, variant{}, arr{};
		const char *key = "filters";
		dbus.message_iter_open_container(&dict, dbus_type_dict_entry, nullptr, &entry);
		dbus.message_iter_append_basic(&entry, dbus_type_string, &key);
		dbus.message_iter_open_container(&entry, dbus_type_variant, "a(sa(us))", &variant);
		dbus.message_iter_open_container(&variant, dbus_type_array, "(sa(us))", &arr);
		for (const auto &filter : filters)
			append_filter_struct(dbus, arr, filter);
		dbus.message_iter_close_container(&variant, &arr);
		dbus.message_iter_close_container(&entry, &variant);
		dbus.message_iter_close_container(&dict, &entry);

		const PortalFilter *selected = nullptr;
		for (const auto &filter : filters)
			if (filter.original_index == state.filter_index) {
				selected = &filter;
				break;
			}
		if (selected) {
			DBusMessageIter cur_entry{}, cur_variant{};
			const char *cur_key = "current_filter";
			dbus.message_iter_open_container(&dict, dbus_type_dict_entry, nullptr, &cur_entry);
			dbus.message_iter_append_basic(&cur_entry, dbus_type_string, &cur_key);
			dbus.message_iter_open_container(&cur_entry, dbus_type_variant, "(sa(us))", &cur_variant);
			append_filter_struct(dbus, cur_variant, *selected);
			dbus.message_iter_close_container(&cur_entry, &cur_variant);
			dbus.message_iter_close_container(&dict, &cur_entry);
		}
	}

	dbus.message_iter_close_container(&args, &dict);

	dbus.error_init(&err);
	DBusMessage *reply = dbus.connection_send_with_reply_and_block(conn, call, 15000, &err);
	dbus.message_unref(call);
	if (!reply || dbus.error_is_set(&err)) {
		dbus.error_free(&err);
		if (reply)
			dbus.message_unref(reply);
		cleanup_conn();
		return PortalOutcome::unavailable;
	}

	DBusMessageIter reply_iter{};
	if (dbus.message_iter_init(reply, &reply_iter) && dbus.message_iter_get_arg_type(&reply_iter) == dbus_type_object_path) {
		const char *returned_path = nullptr;
		dbus.message_iter_get_basic(&reply_iter, &returned_path);
		if (returned_path && *returned_path && request_path != returned_path) {
			request_path = returned_path;
			add_match(request_path);
		}
	}
	dbus.message_unref(reply);

	PortalOutcome outcome = PortalOutcome::cancelled;
	for (;;) {
		if (!dbus.connection_read_write(conn, 1000)) {
			outcome = PortalOutcome::cancelled;
			break;
		}
		bool done = false;
		while (DBusMessage *msg = dbus.connection_pop_message(conn)) {
			if (dbus.message_is_signal(msg, "org.freedesktop.portal.Request", "Response")) {
				const char *path = dbus.message_get_path(msg);
				if (path && request_path == path) {
					DBusMessageIter iter{};
					uint32_t response_code = 1;
					if (dbus.message_iter_init(msg, &iter) && dbus.message_iter_get_arg_type(&iter) == dbus_type_uint32) {
						dbus.message_iter_get_basic(&iter, &response_code);
						if (response_code == 0 && dbus.message_iter_next(&iter) && dbus.message_iter_get_arg_type(&iter) == dbus_type_array) {
							DBusMessageIter results_iter{};
							dbus.message_iter_recurse(&iter, &results_iter);
							while (dbus.message_iter_get_arg_type(&results_iter) == dbus_type_dict_entry) {
								DBusMessageIter entry{}, variant{};
								dbus.message_iter_recurse(&results_iter, &entry);
								const char *key = nullptr;
								if (dbus.message_iter_get_arg_type(&entry) == dbus_type_string) {
									dbus.message_iter_get_basic(&entry, &key);
									if (key && dbus.message_iter_next(&entry) && dbus.message_iter_get_arg_type(&entry) == dbus_type_variant) {
										dbus.message_iter_recurse(&entry, &variant);
										if (std::strcmp(key, "uris") == 0 && dbus.message_iter_get_arg_type(&variant) == dbus_type_array) {
											DBusMessageIter uris{};
											dbus.message_iter_recurse(&variant, &uris);
											while (dbus.message_iter_get_arg_type(&uris) == dbus_type_string) {
												const char *uri = nullptr;
												dbus.message_iter_get_basic(&uris, &uri);
												if (uri) {
													std::string decoded = decode_file_uri(uri);
													if (!decoded.empty())
														chosen_paths.push_back(std::move(decoded));
												}
												dbus.message_iter_next(&uris);
											}
										} else if (std::strcmp(key, "current_filter") == 0 && dbus.message_iter_get_arg_type(&variant) == dbus_type_struct) {
											DBusMessageIter fs{};
											dbus.message_iter_recurse(&variant, &fs);
											if (dbus.message_iter_get_arg_type(&fs) == dbus_type_string) {
												const char *fname = nullptr;
												dbus.message_iter_get_basic(&fs, &fname);
												if (fname)
													chosen_filter_name = fname;
											}
										}
									}
								}
								dbus.message_iter_next(&results_iter);
							}
							outcome = chosen_paths.empty() ? PortalOutcome::cancelled : PortalOutcome::accepted;
						} else {
							outcome = PortalOutcome::cancelled;
						}
					}
					done = true;
				}
			}
			dbus.message_unref(msg);
			if (done)
				break;
		}
		if (done)
			break;
	}

	cleanup_conn();
	return outcome;
}

} // namespace

bool run_portal_picker(const std::filesystem::path &prefix_root)
{
	if (const char *flag = std::getenv("RAVEN_SYSTEM_PICKER"); flag && std::string_view(flag) == "0")
		return false;

	PickerState state{};
	if (!read_all(STDIN_FILENO, &state, sizeof(state)))
		return false;

	// Custom checkboxes (IFileDialogCustomize) stay on Raven's built-in dialog.
	if (state.check_count > 0) {
		restore_stdin(&state, sizeof(state));
		return false;
	}

	const NativePrefix prefix(prefix_root);
	const NativePaths paths(prefix);

	// Resolve starting folder: prefer a valid directory requested by the program, otherwise $HOME.
	std::string initial_folder;
	const std::u16string requested_dir = read_u16(state.dir, picker_max_path);
	if (!requested_dir.empty()) {
		if (const auto resolved = paths.resolve(requested_dir); resolved && resolved->exists) {
			std::error_code error;
			if (std::filesystem::is_directory(resolved->host, error))
				initial_folder = resolved->host.string();
		}
	}
	if (initial_folder.empty()) {
		if (const char *home = std::getenv("HOME"); home && *home == '/')
			initial_folder = home;
	}

	const auto filters = build_filters(state);
	std::vector<std::string> chosen_paths;
	std::string chosen_filter_name;

	const PortalOutcome outcome = invoke_file_chooser(state, initial_folder, filters, chosen_paths, chosen_filter_name);
	if (outcome == PortalOutcome::unavailable) {
		restore_stdin(&state, sizeof(state));
		return false;
	}

	state.has_result = 0;
	state.result_count = 0;
	state.result[0] = 0;

	if (outcome == PortalOutcome::accepted) {
		if (!chosen_filter_name.empty()) {
			for (const auto &filter : filters)
				if (filter.name == chosen_filter_name) {
					state.filter_index = filter.original_index;
					break;
				}
		}

		const bool folders = (state.options & fos_pick_folders) != 0;
		const bool save = state.save != 0 && !folders;
		const bool write = state.save != 0 || state.writable != 0 || folders;
		const auto &owner = sandbox().parent();
		const std::string defext = save ? default_extension(state) : std::string();

		const size_t limit = (!save && (state.options & fos_allow_multiselect)) ? picker_max_results : 1;
		for (size_t i = 0; i < chosen_paths.size() && state.result_count < limit; ++i) {
			std::filesystem::path host_path(chosen_paths[i]);
			if (save && !defext.empty()) {
				std::error_code error;
				const auto filename = host_path.filename().string();
				if (filename.find('.') == std::string::npos && !std::filesystem::exists(host_path, error))
					host_path += "." + defext;
			}
			const std::u16string dos_path = paths.dos(host_path);
			if (dos_path.empty() || dos_path.size() >= picker_max_path)
				continue;
			if (!owner.empty() && !paths.in_prefix(host_path) && !runtime_panel(owner))
				sandbox().record(host_path, write, owner);
			if (state.result_count == 0) {
				write_u16(state.result, picker_max_path, dos_path);
				const std::filesystem::path dir_host = folders ? host_path : host_path.parent_path();
				write_u16(state.dir, picker_max_path, paths.dos(dir_host));
			}
			write_u16(state.results[state.result_count], picker_max_path, dos_path);
			++state.result_count;
		}
		state.has_result = state.result_count > 0 ? 1 : 0;
	}

	write_all(STDOUT_FILENO, &state, sizeof(state));
	return true;
}

} // namespace raven
