#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>

namespace hive::layout {

inline constexpr size_t kBakedBezierPoints = 255;
inline constexpr size_t kMaxBezierCurves = 64;

struct Rect {
    int32_t x = 0;
    int32_t y = 0;
    uint32_t width = 0;
    uint32_t height = 0;

    bool operator==(const Rect& other) const = default;
};

class CBezierCurve {
public:
    CBezierCurve();
    CBezierCurve(double x1, double y1, double x2, double y2);

    bool setup(double x1, double y1, double x2, double y2, std::string* err = nullptr);
    double get_y_for_point(double x) const;

    bool valid() const { return valid_; }
    double x1() const { return x1_; }
    double y1() const { return y1_; }
    double x2() const { return x2_; }
    double y2() const { return y2_; }

private:
    static double sample_cubic(double t, double p1, double p2);
    static double sample_cubic_derivative(double t, double p1, double p2);
    double solve_t_for_x(double x) const;
    void bake();

    double x1_ = 0.0;
    double y1_ = 0.0;
    double x2_ = 1.0;
    double y2_ = 1.0;
    bool valid_ = true;
    std::array<double, kBakedBezierPoints> baked_y_{};
};

class BezierRegistry {
public:
    BezierRegistry();

    bool register_curve(
        std::string_view name,
        double x1,
        double y1,
        double x2,
        double y2,
        std::string& err
    );

    bool has_curve(std::string_view name) const;
    double eval(std::string_view name, double x) const;
    bool try_eval(std::string_view name, double x, double& out_y, std::string& err) const;
    size_t size() const { return curves_.size(); }

private:
    std::unordered_map<std::string, CBezierCurve> curves_;
};

struct AnimatedRect {
    Rect start_rect;
    Rect target_rect;
    uint32_t duration_ms = 0;
    std::string curve = "default";
    bool snap_immediately = false;
};

class AnimationScheduler {
public:
    static Rect sample(
        const AnimatedRect& anim,
        double elapsed_ms,
        const BezierRegistry& registry,
        bool animations_enabled = true
    );
};

}  // namespace hive::layout
