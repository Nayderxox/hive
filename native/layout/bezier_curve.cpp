#include "bezier_curve.hpp"

#include <algorithm>
#include <cmath>
#include <limits>

namespace hive::layout {

namespace {

bool is_valid_curve_name(std::string_view name) {
    if (name.empty() || name.size() > 64U) {
        return false;
    }
    for (const char ch : name) {
        const bool ok = (ch >= 'a' && ch <= 'z')
            || (ch >= 'A' && ch <= 'Z')
            || (ch >= '0' && ch <= '9')
            || ch == '_' || ch == '-' || ch == '.';
        if (!ok) {
            return false;
        }
    }
    return true;
}

}  // namespace

CBezierCurve::CBezierCurve() {
    bake();
}

CBezierCurve::CBezierCurve(double x1, double y1, double x2, double y2) {
    if (!setup(x1, y1, x2, y2, nullptr)) {
        x1_ = 0.0;
        y1_ = 0.0;
        x2_ = 1.0;
        y2_ = 1.0;
        valid_ = false;
        bake();
    }
}

bool CBezierCurve::setup(double x1, double y1, double x2, double y2, std::string* err) {
    if (!std::isfinite(x1) || !std::isfinite(y1) || !std::isfinite(x2) || !std::isfinite(y2)) {
        if (err != nullptr) {
            *err = "Bezier control points must be finite";
        }
        return false;
    }
    if (x1 < 0.0 || x1 > 1.0 || x2 < 0.0 || x2 > 1.0) {
        if (err != nullptr) {
            *err = "Bezier x1 and x2 must be in [0.0, 1.0]";
        }
        return false;
    }
    if (y1 < -2.0 || y1 > 3.0 || y2 < -2.0 || y2 > 3.0) {
        if (err != nullptr) {
            *err = "Bezier y1 and y2 must be in [-2.0, 3.0]";
        }
        return false;
    }
    x1_ = x1;
    y1_ = y1;
    x2_ = x2;
    y2_ = y2;
    valid_ = true;
    bake();
    return true;
}

double CBezierCurve::sample_cubic(double t, double p1, double p2) {
    const double u = 1.0 - t;
    return 3.0 * u * u * t * p1 + 3.0 * u * t * t * p2 + t * t * t;
}

double CBezierCurve::sample_cubic_derivative(double t, double p1, double p2) {
    const double u = 1.0 - t;
    return 3.0 * u * u * p1 + 6.0 * u * t * (p2 - p1) + 3.0 * t * t * (1.0 - p2);
}

double CBezierCurve::solve_t_for_x(double x) const {
    if (x <= 0.0) {
        return 0.0;
    }
    if (x >= 1.0) {
        return 1.0;
    }

    double lo = 0.0;
    double hi = 1.0;
    double t = x;

    for (int iter = 0; iter < 32; ++iter) {
        const double current_x = sample_cubic(t, x1_, x2_);
        const double diff = current_x - x;
        if (std::abs(diff) < 1e-7) {
            return t;
        }
        if (diff < 0.0) {
            lo = t;
        } else {
            hi = t;
        }

        const double dx = sample_cubic_derivative(t, x1_, x2_);
        bool used_newton = false;
        if (std::abs(dx) > 1e-9) {
            const double next_t = t - diff / dx;
            if (next_t > lo && next_t < hi) {
                t = next_t;
                used_newton = true;
            }
        }
        if (!used_newton) {
            t = 0.5 * (lo + hi);
        }
    }
    return t;
}

void CBezierCurve::bake() {
    baked_y_[0] = 0.0;
    baked_y_[kBakedBezierPoints - 1] = 1.0;
    for (size_t i = 1; i + 1 < kBakedBezierPoints; ++i) {
        const double x = static_cast<double>(i) / static_cast<double>(kBakedBezierPoints - 1);
        const double t = solve_t_for_x(x);
        baked_y_[i] = sample_cubic(t, y1_, y2_);
    }
}

double CBezierCurve::get_y_for_point(double x) const {
    if (!std::isfinite(x) || x <= 0.0) {
        return 0.0;
    }
    if (x >= 1.0) {
        return 1.0;
    }
    const double scaled = x * static_cast<double>(kBakedBezierPoints - 1);
    const size_t idx0 = static_cast<size_t>(scaled);
    if (idx0 + 1 >= kBakedBezierPoints) {
        return baked_y_[kBakedBezierPoints - 1];
    }
    const double frac = scaled - static_cast<double>(idx0);
    return baked_y_[idx0] + (baked_y_[idx0 + 1] - baked_y_[idx0]) * frac;
}

BezierRegistry::BezierRegistry() {
    std::string ignored;
    register_curve("linear", 0.0, 0.0, 1.0, 1.0, ignored);
    register_curve("default", 0.23, 1.0, 0.32, 1.0, ignored);
    register_curve("easeOutQuint", 0.23, 1.0, 0.32, 1.0, ignored);
    register_curve("easeInOutCubic", 0.65, 0.05, 0.36, 1.0, ignored);
    register_curve("overshot", 0.05, 0.9, 0.1, 1.05, ignored);
    register_curve("quick", 0.15, 0.0, 0.1, 1.0, ignored);
}

bool BezierRegistry::register_curve(
    std::string_view name,
    double x1,
    double y1,
    double x2,
    double y2,
    std::string& err
) {
    if (!is_valid_curve_name(name)) {
        err = "Invalid bezier curve name";
        return false;
    }
    const std::string key(name);
    if (curves_.find(key) == curves_.end() && curves_.size() >= kMaxBezierCurves) {
        err = "Bezier curve registry limit reached";
        return false;
    }
    CBezierCurve curve;
    if (!curve.setup(x1, y1, x2, y2, &err)) {
        return false;
    }
    curves_[key] = curve;
    return true;
}

bool BezierRegistry::has_curve(std::string_view name) const {
    return curves_.find(std::string(name)) != curves_.end();
}

double BezierRegistry::eval(std::string_view name, double x) const {
    auto it = curves_.find(std::string(name));
    if (it == curves_.end()) {
        it = curves_.find("default");
    }
    if (it == curves_.end()) {
        return std::clamp(x, 0.0, 1.0);
    }
    return it->second.get_y_for_point(x);
}

bool BezierRegistry::try_eval(std::string_view name, double x, double& out_y, std::string& err) const {
    if (!std::isfinite(x) || x < 0.0 || x > 1.0) {
        err = "Bezier x must be finite and in [0.0, 1.0]";
        return false;
    }
    const auto it = curves_.find(std::string(name));
    if (it == curves_.end()) {
        err = "Unknown bezier curve";
        return false;
    }
    out_y = it->second.get_y_for_point(x);
    return true;
}

Rect AnimationScheduler::sample(
    const AnimatedRect& anim,
    double elapsed_ms,
    const BezierRegistry& registry,
    bool animations_enabled
) {
    if (anim.snap_immediately || !animations_enabled || anim.duration_ms == 0U
        || !std::isfinite(elapsed_ms)
        || elapsed_ms >= static_cast<double>(anim.duration_ms)) {
        Rect snapped = anim.target_rect;
        snapped.width = std::max<uint32_t>(1U, snapped.width);
        snapped.height = std::max<uint32_t>(1U, snapped.height);
        return snapped;
    }
    if (elapsed_ms <= 0.0) {
        Rect initial = anim.start_rect;
        initial.width = std::max<uint32_t>(1U, initial.width);
        initial.height = std::max<uint32_t>(1U, initial.height);
        return initial;
    }

    const double progress = elapsed_ms / static_cast<double>(anim.duration_ms);
    const double eased = registry.eval(anim.curve, progress);

    auto interp_i32 = [eased](int32_t a, int32_t b) -> int32_t {
        const double val = static_cast<double>(a) + (static_cast<double>(b) - static_cast<double>(a)) * eased;
        const long long rounded = std::llround(val);
        const long long clamped = std::clamp<long long>(
            rounded,
            std::numeric_limits<int32_t>::min(),
            std::numeric_limits<int32_t>::max()
        );
        return static_cast<int32_t>(clamped);
    };

    auto interp_dim = [eased](uint32_t a, uint32_t b) -> uint32_t {
        const double val = static_cast<double>(a) + (static_cast<double>(b) - static_cast<double>(a)) * eased;
        const long long rounded = std::llround(val);
        const long long clamped = std::clamp<long long>(
            rounded,
            1LL,
            static_cast<long long>(std::numeric_limits<uint32_t>::max())
        );
        return static_cast<uint32_t>(clamped);
    };

    Rect out{};
    out.x = interp_i32(anim.start_rect.x, anim.target_rect.x);
    out.y = interp_i32(anim.start_rect.y, anim.target_rect.y);
    out.width = interp_dim(anim.start_rect.width, anim.target_rect.width);
    out.height = interp_dim(anim.start_rect.height, anim.target_rect.height);
    return out;
}

}  // namespace hive::layout
