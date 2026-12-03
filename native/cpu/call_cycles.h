#pragma once

#include <x86intrin.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>

#include "served_stub.h"

namespace raven {

// What the calls through served stubs cost, and the NT system calls of threads in the agent's hands (timed in its handler, agent.S), in
// time stamp counter cycles, when RAVEN_CYCLES is set to the seconds between reports.
//
// Lag & continuous stutter detector:
// - RAVEN_LAG_MS=N (milliseconds, e.g. 20) enables real-time detection of single API/lock/turn spikes, continuous multi-second lag
//   episodes, Vulkan frame hitches / continuous FPS drops, and in-flight freezes (>250ms) with near-zero overhead on fast calls.
// - Automatically enabled with a 20 ms threshold when RAVEN_CYCLES is set (unless RAVEN_LAG_MS=0).
// - Optional RAVEN_FRAME_LAG_MS=N overrides the frame-time hitch threshold (default max(33, lag_ms * 1.5) ms).
class CallCycles {
public:
	static CallCycles &instance()
	{
		static CallCycles cycles;
		return cycles;
	}
	bool enabled() const { return interval.count() > 0; }
	bool lag_enabled() const { return lag_threshold_ms > 0.0; }
	bool any_enabled() const { return enabled() || lag_enabled(); }
	void enter_flight(uint64_t stub, uint64_t since)
	{
		if (!lag_enabled())
			return;
		if (ActiveSlot *slot = thread_slot()) {
			slot->since.store(since, std::memory_order_relaxed);
			slot->last_warn_tsc.store(0, std::memory_order_relaxed);
			slot->stub.store(stub, std::memory_order_release);
		}
	}
	void leave_flight()
	{
		if (!lag_enabled())
			return;
		if (ActiveSlot *slot = thread_slot())
			slot->stub.store(0, std::memory_order_release);
	}

	void set_names(std::map<uint64_t, std::string> stubs)
	{
		std::lock_guard lock(mutex);
		names = std::move(stubs);
		names_ready.store(true, std::memory_order_release);
	}
	// A system call is counted by its number, which no stub's address equals; its name is known once it is served.
	void name_service(uint64_t number, const std::string &name)
	{
		if (!any_enabled())
			return;
		std::lock_guard lock(mutex);
		names.try_emplace(number, name);
	}
	// The runtime sees the call `stub` in `block` at `now`: the cycles it returns are the time it was seen, for answered(). A call answered
	// beside the turn is counted once it is known to be answered there, with the time it was seen.
	uint64_t seen(const uint64_t *block, uint64_t stub, uint64_t now = __rdtsc())
	{
		if (!any_enabled())
			return now;
		const uint64_t entered = block ? block[served_stub::entered] : 0;
		const uint64_t turn = std::exchange(waited, 0);
		uint64_t clamped_turn = 0;
		if (entered && now >= entered && now - entered < limit)
			clamped_turn = std::min(turn, now - entered);
		else if (turn && turn < limit)
			clamped_turn = turn;

		if (lag_enabled()) {
			cur_turn = clamped_turn;
			if (ActiveSlot *slot = thread_slot()) {
				slot->since.store(now, std::memory_order_relaxed);
				slot->last_warn_tsc.store(0, std::memory_order_relaxed);
				slot->stub.store(stub, std::memory_order_release);
			}
		}

		if (!enabled())
			return now;

		const uint64_t last = block[served_stub::last_stub],
			answered = block[served_stub::answered], resumed = block[served_stub::resumed];
		std::lock_guard lock(mutex);
		auto &entry = calls[stub];
		++entry.count;
		if (entered && now >= entered && now - entered < limit) {
			const uint64_t part = std::min(turn, now - entered);
			entry.boundary += now - entered - part;
			entry.turn += part;
		}
		if (last && answered && resumed >= answered && resumed - answered < limit) {
			auto &previous = calls[last];
			previous.back += resumed - answered;
			++previous.returns;
		}
		return now;
	}
	// The runtime answers the call `stub` it saw at `since`, beside the turn or in it; it stamps the block for the next call to find.
	void answered(uint64_t *block, uint64_t stub, uint64_t since, bool beside = false)
	{
		if (!any_enabled())
			return;
		const uint64_t now = __rdtsc();
		const uint64_t service_cycles = now >= since ? now - since : 0;
		const uint64_t lock_cycles = std::exchange(locked, 0);
		const uint64_t copy_count = std::exchange(copies, 0);
		const uint64_t whole_flag = std::exchange(whole, 0) * beside;
		const uint64_t desktop_flag = std::exchange(desktop, 0) * !beside;
		const uint64_t turn_cycles = std::exchange(cur_turn, 0);

		if (lag_enabled()) {
			if (ActiveSlot *slot = thread_slot())
				slot->stub.store(0, std::memory_order_release);
			const uint64_t thresh = lag_threshold_cycles.load(std::memory_order_relaxed);
			if (service_cycles >= thresh || turn_cycles >= thresh || lock_cycles >= thresh)
				record_lag_spike(stub, service_cycles, turn_cycles, lock_cycles, beside, whole_flag != 0, desktop_flag != 0);
		}

		if (!enabled())
			return;

		block[served_stub::last_stub] = stub;
		block[served_stub::answered] = now;
		std::lock_guard lock(mutex);
		auto &entry = calls[stub];
		entry.service += service_cycles;
		if (service_cycles > entry.max_service)
			entry.max_service = service_cycles;
		if (lag_enabled() && service_cycles >= lag_threshold_cycles.load(std::memory_order_relaxed))
			++entry.spikes;
		if (beside)
			++entry.beside;
		entry.locked += lock_cycles;
		entry.copies += copy_count;
		// A call that went to the turn after all counts only the turn's answer.
		entry.whole += whole_flag;
		entry.desktop += desktop_flag;
		report();
	}
	// Called when a Vulkan swapchain finishes presenting a frame on `window`.
	void presented(uint64_t window, uint32_t width, uint32_t height, uint64_t present_ns = 0)
	{
		if (!lag_enabled() || width < 256 || height < 256)
			return;
		const auto now = std::chrono::steady_clock::now();
		std::lock_guard lock(lag_mutex);
		calibrate_tsc(now);
		auto &fs = frames[window];
		if (!fs.has_last) {
			fs.has_last = true;
			fs.last = now;
			return;
		}
		const double dt_ms = std::chrono::duration<double, std::milli>(now - fs.last).count();
		fs.last = now;
		// Gaps above 2 seconds are idle/minimized windows, not active rendering hitches.
		if (dt_ms > 2000.0) {
			finish_frame_drop_locked(window, fs, now);
			return;
		}
		if (dt_ms >= frame_lag_threshold_ms) {
			++total_frame_hitches;
			if (dt_ms > worst_frame_ms)
				worst_frame_ms = dt_ms;
			if (fs.slow_streak == 0) {
				fs.streak_start = now;
				fs.streak_last_report = now;
				fs.streak_sum_ms = 0.0;
				fs.streak_worst_ms = 0.0;
			}
			++fs.slow_streak;
			fs.streak_sum_ms += dt_ms;
			if (dt_ms > fs.streak_worst_ms)
				fs.streak_worst_ms = dt_ms;

			if (fs.slow_streak == 1) {
				if (now - fs.last_single_log >= std::chrono::milliseconds(250)) {
					fs.last_single_log = now;
					std::string top = summarize_recent_window_locked();
					char buf[512];
					const int n = std::snprintf(buf, sizeof buf,
						"lag: [+%6.2fs] FRAME hitch %.1fms (%.1f fps, present=%.1fms, %ux%u)%s%s\n",
						elapsed_s(now), dt_ms, 1000.0 / std::max(dt_ms, 0.1), double(present_ns) / 1e6,
						width, height, top.empty() ? "" : " | ", top.c_str());
					write_stderr(buf, n);
				}
			} else if (fs.slow_streak >= 3 && now - fs.streak_last_report >= std::chrono::seconds(2)) {
				fs.streak_last_report = now;
				const double avg = fs.streak_sum_ms / double(fs.slow_streak);
				const double dur = std::chrono::duration<double>(now - fs.streak_start).count();
				std::string top = summarize_recent_window_locked();
				char buf[640];
				const int n = std::snprintf(buf, sizeof buf,
					"lag: [+%6.2fs] CONTINUOUS FRAME DROP (%u slow frames over %.1fs, avg=%.1fms / %.1f fps, worst=%.1fms, %ux%u)%s%s\n",
					elapsed_s(now), fs.slow_streak, dur, avg, 1000.0 / std::max(avg, 0.1), fs.streak_worst_ms,
					width, height, top.empty() ? "" : "\nlag:   culprits: ", top.c_str());
				write_stderr(buf, n);
			}
		} else {
			finish_frame_drop_locked(window, fs, now);
		}
	}
	// The host thread of the calling thread waited `cycles` for the runtime's turn before it saw the call it is about to see; 0 when it
	// sees the call without having waited.
	void waited_turn(uint64_t cycles)
	{
		if (any_enabled())
			waited = cycles;
	}
	// A system call the agent took, from a guest whose served block is `served`: what the signal took from the guest's stamp to the
	// handler's (`stamps`, see agent.h) and, for the call answered before it, from the handler letting the guest go to the guest's stamp
	// at the landing. Each stamp counts once.
	void signalled(uint64_t *served, const uint64_t *stamps, uint64_t number)
	{
		if (!enabled() || !served)
			return;
		const uint64_t asked = std::exchange(served[served_stub::service_asked], 0), entered = stamps[served_stub::entered];
		const uint64_t landed = std::exchange(served[served_stub::service_resumed], 0), left = stamps[served_stub::resumed];
		std::lock_guard lock(mutex);
		if (asked && entered >= asked && entered - asked < limit) {
			auto &entry = calls[number];
			entry.delivery += entered - asked;
			++entry.deliveries;
		}
		if (landed && left && landed >= left && landed - left < limit) {
			auto &entry = calls[served[served_stub::service_last]];
			entry.sigreturn += landed - left;
			++entry.sigreturns;
		}
	}
	// The host thread waited `cycles` for a lock another thread held, in the call it serves.
	void waited_lock(uint64_t cycles)
	{
		if (any_enabled())
			locked += cycles;
	}
	// The host thread had the kernel copy guest memory, in the call it serves.
	void copied()
	{
		if (enabled())
			++copies;
	}
	// The host thread took the desktop lock whole for a call it answers beside the turn, which stops every other thread's call on the
	// desktop until it is done.
	void took_whole()
	{
		if (any_enabled())
			whole = 1;
	}
	// The turn took the desktop lock for the call it answers.
	void took_desktop()
	{
		if (any_enabled())
			desktop = 1;
	}

	~CallCycles()
	{
		stop_watchdog();
		{
			std::lock_guard lock(mutex);
			if (!calls.empty())
				report(true);
		}
		if (lag_enabled()) {
			std::lock_guard lock(lag_mutex);
			const auto now = std::chrono::steady_clock::now();
			flush_lag_window_locked(now, true);
			for (auto &[win, fs] : frames)
				finish_frame_drop_locked(win, fs, now);
			report_lag_summary_locked();
		}
	}

private:
	struct Entry {
		uint64_t count = 0, returns = 0, beside = 0, boundary = 0, turn = 0, service = 0, back = 0, locked = 0, copies = 0, whole = 0, desktop = 0;
		uint64_t delivery = 0, deliveries = 0, sigreturn = 0, sigreturns = 0;
		uint64_t max_service = 0, spikes = 0;
	};
	struct LagStat {
		uint64_t count = 0, in_turn = 0, whole = 0;
		double total_ms = 0.0, max_ms = 0.0, turn_ms = 0.0, lock_ms = 0.0;
	};
	struct FrameState {
		bool has_last = false;
		std::chrono::steady_clock::time_point last{};
		std::chrono::steady_clock::time_point last_single_log{};
		std::chrono::steady_clock::time_point streak_start{};
		std::chrono::steady_clock::time_point streak_last_report{};
		uint32_t slow_streak = 0;
		double streak_sum_ms = 0.0;
		double streak_worst_ms = 0.0;
	};
	struct alignas(64) ActiveSlot {
		std::atomic<uint64_t> stub{0};
		std::atomic<uint64_t> since{0};
		std::atomic<uint64_t> last_warn_tsc{0};
		std::atomic<uint32_t> tid{0};
	};

	static constexpr size_t max_slots = 128;
	// A stretch longer than this many cycles (about a second) is a guest that was stopped or descheduled, not the cost of a call.
	static constexpr uint64_t limit = 4'000'000'000ULL;

	std::chrono::seconds interval{std::getenv("RAVEN_CYCLES") ? std::max(1, std::atoi(std::getenv("RAVEN_CYCLES"))) : 0};
	double lag_threshold_ms = init_lag_threshold_ms();
	double frame_lag_threshold_ms = init_frame_lag_ms(lag_threshold_ms);
	double freeze_threshold_ms = std::max(250.0, lag_threshold_ms * 8.0);
	std::chrono::steady_clock::time_point boot_clock = std::chrono::steady_clock::now();
	uint64_t boot_tsc = __rdtsc();
	double tsc_per_ms = estimate_tsc_per_ms();
	std::atomic<uint64_t> lag_threshold_cycles{uint64_t(std::max(1.0, lag_threshold_ms * tsc_per_ms))};
	std::atomic<bool> names_ready{false};

	std::chrono::steady_clock::time_point last_report = std::chrono::steady_clock::now();
	std::mutex mutex;
	std::map<uint64_t, std::string> names;
	std::map<uint64_t, Entry> calls;

	std::mutex lag_mutex;
	std::chrono::steady_clock::time_point window_start = std::chrono::steady_clock::now();
	uint64_t window_spikes = 0;
	uint64_t window_logged = 0;
	double window_lost_ms = 0.0;
	std::unordered_map<std::string, LagStat> window_apis;
	std::unordered_map<std::string, LagStat> prev_window_apis;
	// Continuous multi-second lag episode tracking.
	uint32_t continuous_seconds = 0;
	uint32_t continuous_episodes = 0;
	uint64_t episode_spikes = 0;
	double episode_lost_ms = 0.0;
	std::chrono::steady_clock::time_point episode_start{};
	std::chrono::steady_clock::time_point episode_last_report{};
	std::unordered_map<std::string, LagStat> episode_apis;
	// Lifetime totals for shutdown summary.
	uint64_t total_spikes = 0;
	uint64_t total_freezes = 0;
	uint64_t total_frame_hitches = 0;
	double worst_spike_ms = 0.0;
	double worst_frame_ms = 0.0;
	std::string worst_spike_api;
	std::unordered_map<std::string, LagStat> lifetime_apis;
	std::unordered_map<uint64_t, FrameState> frames;

	// Lock-free active-call tracking for the in-flight freeze watchdog.
	ActiveSlot slots[max_slots]{};
	std::atomic<size_t> next_slot{0};
	std::mutex watchdog_mutex;
	std::condition_variable watchdog_cv;
	bool watchdog_stop = false;
	std::thread watchdog_thread;

	// The turn the host thread waited for, kept until the call it waited for is seen.
	static inline thread_local uint64_t waited = 0;
	static inline thread_local uint64_t cur_turn = 0;
	// The lock the host thread waited for in the call it serves, kept until it answers it.
	static inline thread_local uint64_t locked = 0;
	// The kernel's copies of guest memory, kept until the call they were made for is answered.
	static inline thread_local uint64_t copies = 0;
	// Whether the call took the desktop lock whole beside the turn, kept until it is answered.
	static inline thread_local uint64_t whole = 0;
	// Whether the turn took the desktop lock for the call, kept until it is answered.
	static inline thread_local uint64_t desktop = 0;

	CallCycles()
	{
		if (lag_enabled())
			start_watchdog();
	}

	static double init_lag_threshold_ms()
	{
		if (const char *env = std::getenv("RAVEN_LAG_MS")) {
			const double v = std::atof(env);
			return v > 0.0 ? v : 0.0;
		}
		if (std::getenv("RAVEN_CYCLES"))
			return 20.0;
		return 0.0;
	}

	static double init_frame_lag_ms(double lag_ms)
	{
		if (const char *env = std::getenv("RAVEN_FRAME_LAG_MS")) {
			const double v = std::atof(env);
			if (v > 0.0)
				return v;
		}
		return std::max(33.0, lag_ms * 1.5);
	}

	static double estimate_tsc_per_ms()
	{
		std::ifstream cpuinfo("/proc/cpuinfo");
		for (std::string line; std::getline(cpuinfo, line);) {
			if (line.starts_with("cpu MHz")) {
				if (const size_t colon = line.find(':'); colon != std::string::npos) {
					const double mhz = std::atof(line.c_str() + colon + 1);
					if (mhz > 500.0 && mhz < 10000.0)
						return mhz * 1000.0;
				}
			}
		}
		return 2500000.0;
	}

	void calibrate_tsc(std::chrono::steady_clock::time_point now)
	{
		const double ms = std::chrono::duration<double, std::milli>(now - boot_clock).count();
		if (ms < 50.0)
			return;
		const uint64_t now_tsc = __rdtsc();
		if (now_tsc <= boot_tsc)
			return;
		const double rate = double(now_tsc - boot_tsc) / ms;
		if (rate > 500000.0 && rate < 10000000.0) {
			tsc_per_ms = rate;
			lag_threshold_cycles.store(uint64_t(std::max(1.0, lag_threshold_ms * tsc_per_ms)), std::memory_order_relaxed);
		}
	}

	double elapsed_s(std::chrono::steady_clock::time_point now) const
	{
		return std::chrono::duration<double>(now - boot_clock).count();
	}

	static void write_stderr(const char *data, int length)
	{
		if (length <= 0)
			return;
		const size_t total = size_t(length);
		for (size_t written = 0; written < total;) {
			const ssize_t result = ::write(STDERR_FILENO, data + written, total - written);
			if (result <= 0)
				break;
			written += size_t(result);
		}
	}

	ActiveSlot *thread_slot()
	{
		static thread_local ActiveSlot *slot = nullptr;
		static thread_local bool assigned = false;
		if (!assigned) {
			assigned = true;
			const size_t index = next_slot.fetch_add(1, std::memory_order_relaxed);
			if (index < max_slots) {
				slot = &slots[index];
				slot->tid.store(uint32_t(::syscall(SYS_gettid)), std::memory_order_relaxed);
			}
		}
		return slot;
	}

	static bool is_blocking_wait_api(std::string_view name)
	{
		static constexpr std::string_view blocking[] = {
			"Sleep", "SleepEx", "SwitchToThread",
			"WaitForSingleObject", "WaitForSingleObjectEx",
			"WaitForMultipleObjects", "WaitForMultipleObjectsEx",
			"MsgWaitForMultipleObjects", "MsgWaitForMultipleObjectsEx",
			"SignalObjectAndWait", "NtWaitForSingleObject", "NtWaitForMultipleObjects",
			"NtDelayExecution", "NtWaitForAlertByThreadId", "NtWaitForKeyedEvent",
			"NtRemoveIoCompletion", "NtRemoveIoCompletionEx",
			"GetQueuedCompletionStatus", "GetQueuedCompletionStatusEx",
			"GetOverlappedResult", "GetOverlappedResultEx",
			"GetMessageW", "GetMessageA", "WaitMessage",
			"RtlWaitOnAddress", "WaitOnAddress", "RavenRuntimeWaitOnAddress", "RavenLinkWait",
			"select", "WSAPoll", "WSAWaitForMultipleEvents", "recv", "recvfrom", "WSARecv", "WSARecvFrom", "accept", "WSAAccept",
			"getaddrinfo", "GetAddrInfoW", "GetAddrInfoExW", "GetAddrInfoExA", "getnameinfo", "GetNameInfoW",
			"ConnectNamedPipe", "WaitNamedPipeW", "ReadDirectoryChangesW",
			"DialogBoxIndirectParamW", "DialogBoxParamW", "MessageBoxW", "MessageBoxA",
			"GetOpenFileNameW", "GetSaveFileNameW",
		};
		for (const auto item : blocking)
			if (name == item)
				return true;
		return false;
	}

	std::string lookup_name(uint64_t stub)
	{
		if (!names_ready.load(std::memory_order_acquire))
			return "?";
		std::lock_guard lock(mutex);
		const auto it = names.find(stub);
		return it == names.end() ? std::string("?") : it->second;
	}

	static std::string format_top_apis(const std::unordered_map<std::string, LagStat> &table, size_t max_items = 5)
	{
		if (table.empty())
			return {};
		std::vector<std::pair<double, const std::pair<const std::string, LagStat> *>> ranked;
		ranked.reserve(table.size());
		for (const auto &kv : table)
			ranked.emplace_back(kv.second.total_ms, &kv);
		std::sort(ranked.begin(), ranked.end(), [](const auto &a, const auto &b) { return a.first > b.first; });
		std::string out;
		for (size_t i = 0; i < ranked.size() && i < max_items; ++i) {
			if (i)
				out += " | ";
			const auto &[name, st] = *ranked[i].second;
			char buf[192];
			const int n = std::snprintf(buf, sizeof buf, "%s %.0fms (max %.0fms, %llux%s%s)",
				name.c_str(), st.total_ms, st.max_ms, (unsigned long long)st.count,
				st.turn_ms >= 5.0 ? ", turn" : "",
				st.in_turn ? ", in-turn" : st.whole ? ", whole-desk" : "");
			if (n > 0)
				out.append(buf, std::min(size_t(n), sizeof buf - 1));
		}
		return out;
	}

	std::string summarize_recent_window_locked() const
	{
		if (!window_apis.empty())
			return format_top_apis(window_apis, 4);
		return format_top_apis(prev_window_apis, 4);
	}

	void finish_frame_drop_locked(uint64_t, FrameState &fs, std::chrono::steady_clock::time_point now)
	{
		if (fs.slow_streak >= 3) {
			const double avg = fs.streak_sum_ms / double(fs.slow_streak);
			const double dur = std::chrono::duration<double>(now - fs.streak_start).count();
			char buf[384];
			const int n = std::snprintf(buf, sizeof buf,
				"lag: [+%6.2fs] CONTINUOUS FRAME DROP ENDED (%u slow frames, %.1fs, avg=%.1fms / %.1f fps, worst=%.1fms)\n",
				elapsed_s(now), fs.slow_streak, dur, avg, 1000.0 / std::max(avg, 0.1), fs.streak_worst_ms);
			write_stderr(buf, n);
		}
		fs.slow_streak = 0;
		fs.streak_sum_ms = 0.0;
		fs.streak_worst_ms = 0.0;
	}

	void flush_lag_window_locked(std::chrono::steady_clock::time_point now, bool ending)
	{
		const double elapsed_window = std::chrono::duration<double>(now - window_start).count();
		if (!ending && elapsed_window < 1.0)
			return;
		const double burst_ms_threshold = std::max(80.0, lag_threshold_ms * 4.0);
		const bool heavy = window_spikes >= 3 || window_lost_ms >= burst_ms_threshold;

		if (heavy) {
			if (continuous_seconds == 0) {
				episode_start = window_start;
				episode_last_report = now;
				episode_spikes = 0;
				episode_lost_ms = 0.0;
				episode_apis.clear();
			}
			++continuous_seconds;
			episode_spikes += window_spikes;
			episode_lost_ms += window_lost_ms;
			for (const auto &[name, st] : window_apis) {
				auto &ep = episode_apis[name];
				ep.count += st.count;
				ep.in_turn += st.in_turn;
				ep.whole += st.whole;
				ep.total_ms += st.total_ms;
				ep.turn_ms += st.turn_ms;
				ep.lock_ms += st.lock_ms;
				if (st.max_ms > ep.max_ms)
					ep.max_ms = st.max_ms;
			}
			if (continuous_seconds == 1 && (window_lost_ms >= 150.0 || window_spikes >= 5)) {
				const std::string top = format_top_apis(window_apis, 5);
				char buf[640];
				const int n = std::snprintf(buf, sizeof buf,
					"lag: [+%6.2fs] STUTTER BURST (%llu spikes, %.0fms lost in %.1fs)\nlag:   top: %s\n",
					elapsed_s(now), (unsigned long long)window_spikes, window_lost_ms, std::max(elapsed_window, 0.1), top.c_str());
				write_stderr(buf, n);
			} else if (continuous_seconds >= 2 && (ending || now - episode_last_report >= std::chrono::seconds(2))) {
				if (continuous_seconds == 2)
					++continuous_episodes;
				episode_last_report = now;
				const double dur = std::chrono::duration<double>(now - episode_start).count();
				const std::string top = format_top_apis(episode_apis, 5);
				char buf[640];
				const int n = std::snprintf(buf, sizeof buf,
					"lag: [+%6.2fs] CONTINUOUS LAG (%.1fs ongoing, %llu spikes, %.0fms lost)\nlag:   top: %s\n",
					elapsed_s(now), dur, (unsigned long long)episode_spikes, episode_lost_ms, top.c_str());
				write_stderr(buf, n);
			}
		} else if (continuous_seconds >= 2) {
			const double dur = std::chrono::duration<double>(window_start - episode_start).count();
			const std::string top = format_top_apis(episode_apis, 5);
			char buf[640];
			const int n = std::snprintf(buf, sizeof buf,
				"lag: [+%6.2fs] CONTINUOUS LAG ENDED (duration %.1fs, %llu spikes, %.0fms lost)\nlag:   top: %s\n",
				elapsed_s(now), dur, (unsigned long long)episode_spikes, episode_lost_ms, top.c_str());
			write_stderr(buf, n);
			continuous_seconds = 0;
			episode_apis.clear();
		} else {
			continuous_seconds = 0;
		}

		prev_window_apis = std::move(window_apis);
		window_apis.clear();
		window_spikes = 0;
		window_logged = 0;
		window_lost_ms = 0.0;
		window_start = now;
	}

	void record_lag_spike(uint64_t stub, uint64_t service_cycles, uint64_t turn_cycles, uint64_t lock_cycles,
		bool beside, bool whole_desktop, bool took_desk)
	{
		const std::string name = lookup_name(stub);
		const bool blocking = is_blocking_wait_api(name);
		const auto now = std::chrono::steady_clock::now();

		std::lock_guard lock(lag_mutex);
		calibrate_tsc(now);
		const double service_ms = double(service_cycles) / tsc_per_ms;
		const double turn_ms = double(turn_cycles) / tsc_per_ms;
		const double lock_ms = double(lock_cycles) / tsc_per_ms;

		// For legitimate blocking waits, only flag turn or lock contention (not the wait duration itself).
		const double effective_ms = blocking ? std::max(turn_ms, lock_ms) : (service_ms + turn_ms);
		if (effective_ms < lag_threshold_ms)
			return;

		flush_lag_window_locked(now, false);

		++window_spikes;
		window_lost_ms += effective_ms;
		++total_spikes;
		if (effective_ms > worst_spike_ms) {
			worst_spike_ms = effective_ms;
			worst_spike_api = name;
		}

		const auto accumulate = [&](std::unordered_map<std::string, LagStat> &table) {
			auto &st = table[name];
			++st.count;
			if (!beside)
				++st.in_turn;
			if (whole_desktop)
				++st.whole;
			st.total_ms += effective_ms;
			st.turn_ms += turn_ms;
			st.lock_ms += lock_ms;
			if (effective_ms > st.max_ms)
				st.max_ms = effective_ms;
		};
		accumulate(window_apis);
		accumulate(lifetime_apis);

		if (window_logged < 8 || effective_ms >= lag_threshold_ms * 4.0) {
			++window_logged;
			const char *mode = beside ? (whole_desktop ? "beside+whole-desktop" : "beside") : (took_desk ? "in-turn+desktop" : "in-turn");
			char buf[384];
			const int n = std::snprintf(buf, sizeof buf,
				"lag: [+%6.2fs] SPIKE tid=%ld api=%s total=%.1fms (service=%.1fms turn=%.1fms lock=%.1fms) [%s]\n",
				elapsed_s(now), long(::syscall(SYS_gettid)), name.c_str(), effective_ms, service_ms, turn_ms, lock_ms, mode);
			write_stderr(buf, n);
		}
	}

	void report_lag_summary_locked() const
	{
		if (!total_spikes && !total_frame_hitches && !total_freezes)
			return;
		std::string text;
		const auto append = [&text](const char *fmt, auto... args) {
			char buf[512];
			const int n = std::snprintf(buf, sizeof buf, fmt, args...);
			if (n > 0)
				text.append(buf, std::min(size_t(n), sizeof buf - 1));
		};
		append("lag: === SUMMARY pid=%d (threshold=%.0fms, frame=%.0fms) ===\n",
			int(::getpid()), lag_threshold_ms, frame_lag_threshold_ms);
		append("lag: spikes=%llu (worst=%.1fms in %s) continuous_episodes=%u freezes=%llu frame_hitches=%llu (worst=%.1fms)\n",
			(unsigned long long)total_spikes, worst_spike_ms, worst_spike_api.empty() ? "-" : worst_spike_api.c_str(),
			continuous_episodes, (unsigned long long)total_freezes, (unsigned long long)total_frame_hitches, worst_frame_ms);
		std::vector<std::pair<double, const std::pair<const std::string, LagStat> *>> ranked;
		ranked.reserve(lifetime_apis.size());
		for (const auto &kv : lifetime_apis)
			ranked.emplace_back(kv.second.total_ms, &kv);
		std::sort(ranked.begin(), ranked.end(), [](const auto &a, const auto &b) { return a.first > b.first; });
		for (size_t i = 0; i < ranked.size() && i < 10; ++i) {
			const auto &[name, st] = *ranked[i].second;
			append("lag:   %-30s %5llu spikes  total=%7.1fms  max=%6.1fms  turn=%6.1fms  lock=%6.1fms  in-turn=%llu\n",
				name.c_str(), (unsigned long long)st.count, st.total_ms, st.max_ms, st.turn_ms, st.lock_ms,
				(unsigned long long)st.in_turn);
		}
		write_stderr(text.data(), int(text.size()));
	}

	void start_watchdog()
	{
		watchdog_thread = std::thread([this] {
			std::unique_lock wlock(watchdog_mutex);
			while (!watchdog_stop) {
				watchdog_cv.wait_for(wlock, std::chrono::milliseconds(150), [this] { return watchdog_stop; });
				if (watchdog_stop)
					break;
				wlock.unlock();
				check_in_flight_freezes();
				wlock.lock();
			}
		});
	}

	void stop_watchdog()
	{
		{
			std::lock_guard wlock(watchdog_mutex);
			watchdog_stop = true;
		}
		watchdog_cv.notify_all();
		if (watchdog_thread.joinable())
			watchdog_thread.join();
	}

	void check_in_flight_freezes()
	{
		const auto now_clock = std::chrono::steady_clock::now();
		const uint64_t now_tsc = __rdtsc();
		{
			std::lock_guard lock(lag_mutex);
			calibrate_tsc(now_clock);
			flush_lag_window_locked(now_clock, false);
		}
		const size_t used = std::min(next_slot.load(std::memory_order_relaxed), max_slots);
		const double rate = tsc_per_ms;
		for (size_t i = 0; i < used; ++i) {
			const uint64_t stub = slots[i].stub.load(std::memory_order_acquire);
			if (!stub)
				continue;
			const uint64_t since = slots[i].since.load(std::memory_order_relaxed);
			if (!since || now_tsc <= since)
				continue;
			const double stuck_ms = double(now_tsc - since) / rate;
			if (stuck_ms < freeze_threshold_ms || stuck_ms > 600000.0)
				continue;
			// Re-verify the slot is still on the exact same call.
			if (slots[i].stub.load(std::memory_order_acquire) != stub || slots[i].since.load(std::memory_order_relaxed) != since)
				continue;
			const uint64_t last_warn = slots[i].last_warn_tsc.load(std::memory_order_relaxed);
			if (last_warn && double(now_tsc - last_warn) / rate < 500.0)
				continue;
			const std::string name = lookup_name(stub);
			if (name == "?" || is_blocking_wait_api(name))
				continue;
			slots[i].last_warn_tsc.store(now_tsc, std::memory_order_relaxed);
			{
				std::lock_guard lock(lag_mutex);
				++total_freezes;
			}
			char buf[256];
			const int n = std::snprintf(buf, sizeof buf,
				"lag: [+%6.2fs] FREEZE IN-FLIGHT tid=%u stuck=%.0fms api=%s\n",
				elapsed_s(now_clock), slots[i].tid.load(std::memory_order_relaxed), stuck_ms, name.c_str());
			write_stderr(buf, n);
		}
	}

	void report(bool ending = false)
	{
		const auto now = std::chrono::steady_clock::now();
		if (!ending && now - last_report < interval)
			return;
		last_report = now;
		std::vector<std::pair<uint64_t, uint64_t>> order;
		uint64_t count = 0, beside = 0, boundary = 0, turn = 0, service = 0, back = 0, returns = 0;
		for (const auto &[stub, entry] : calls) {
			order.emplace_back(entry.boundary + entry.turn + entry.service + entry.back, stub);
			count += entry.count;
			beside += entry.beside;
			boundary += entry.boundary;
			turn += entry.turn;
			service += entry.service;
			back += entry.back;
			returns += entry.returns;
		}
		std::sort(order.rbegin(), order.rend());
		const auto per = [](uint64_t total, uint64_t count) { return (unsigned long long)(count ? total / count : 0); };
		// The whole report goes out in one write, under the process it is about: the processes of a guest share their output, and lines
		// written one by one would mix with another process's report.
		std::string text;
		const auto line = [&text](const char *format, auto... values) {
			char buffer[512];
			const int length = std::snprintf(buffer, sizeof buffer, format, values...);
			if (length > 0)
				text.append(buffer, std::min(size_t(length), sizeof buffer - 1));
		};
		line("cycles: process %d\n", int(getpid()));
		line("cycles: %llu calls, %llu beside the turn, per call boundary %llu turn %llu service %llu return %llu\n",
			(unsigned long long)count, (unsigned long long)beside, per(boundary, count), per(turn, count), per(service, count), per(back, returns));
		// The costliest dozen while the program runs; every call in the report the run ends with.
		const double rate = tsc_per_ms;
		for (size_t index = 0; index < order.size() && (ending || index < 12); ++index) {
			const auto &entry = calls[order[index].second];
			const auto name = names.find(order[index].second);
			// A system call has the signal's way to the agent and back besides: the kernel's part of its boundary and of its return.
			line("cycles:   %-32s %8llu calls %8llu beside  boundary %7llu  turn %9llu  service %9llu  return %7llu  lock %9llu  copies %8llu"
				"  signal %7llu  sigreturn %7llu  whole %8llu  desktop %8llu  max %.1fms spikes %llu\n",
				name == names.end() ? "?" : name->second.c_str(), (unsigned long long)entry.count, (unsigned long long)entry.beside,
				per(entry.boundary, entry.count), per(entry.turn, entry.count), per(entry.service, entry.count), per(entry.back, entry.returns),
				per(entry.locked, entry.count), (unsigned long long)entry.copies, per(entry.delivery, entry.deliveries),
				per(entry.sigreturn, entry.sigreturns), (unsigned long long)entry.whole,
				(unsigned long long)entry.desktop, double(entry.max_service) / rate, (unsigned long long)entry.spikes);
		}
		std::fflush(stderr);
		write_stderr(text.data(), int(text.size()));
		calls.clear();
	}
};

}
