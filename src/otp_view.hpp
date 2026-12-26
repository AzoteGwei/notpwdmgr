// SPDX-License-Identifier: BSD-3-Clause
// Codes on the screen: the code itself, what is left of its time, and the clock
// that it depends on.
#pragma once
#include "otp_session.hpp"
#include "ui.hpp"

#include <functional>
#include <memory>
#include <vector>
#include <wx/panel.h>
#include <wx/timer.h>
#include <wx/weakref.h>

namespace npw {

// Once a second, as long as somebody listens and the window can be seen. A
// hidden or minimised window computes no codes. It starts again when wake() is
// called, which the countdown does whenever it is painted.
class OtpTicker : public wxEvtHandler {
public:
    explicit OtpTicker(wxWindow *seen);
    void add(const void *who, std::function<void(std::int64_t now)>);     // calls it once, at once
    void remove(const void *who);
    void tick();                                  // now, because the clock was corrected
    void wake();
    bool running() const { return timer_.IsRunning(); }

private:
    struct Listener { const void *who; std::function<void(std::int64_t)> call; };
    bool visible() const;
    void on_iconize(wxIconizeEvent &);
    wxWindow *const seen_;
    std::vector<Listener> listeners_;
    wxTimer timer_;
};

// A circle that empties.
class Countdown : public wxWindow {
public:
    Countdown(wxWindow *parent, std::shared_ptr<OtpTicker>);
    void set(int left, int whole);
    static constexpr int kSoon = 5;               // seconds: too late to type this one

private:
    void paint(wxPaintEvent &);
    std::shared_ptr<OtpTicker> ticker_;
    int left_ = 0, whole_ = 1;
};

// The code of one password. It is visible at once, without a click: it is worth
// nothing after half a minute, and whoever opens the node wants to type it. The
// key behind it, which is worth something, is never on the page.
class OtpView : public wxPanel {
public:
    OtpView(wxWindow *parent, Otp, std::shared_ptr<OtpTicker>, int bigger);
    ~OtpView() override;
    OtpView(const OtpView &) = delete;
    OtpView &operator=(const OtpView &) = delete;
    OtpView(OtpView &&) = delete;
    OtpView &operator=(OtpView &&) = delete;

    bool timed() const { return otp_.type() == Otp::Type::Totp; }
    wxString whose() const;                       // "GitHub · alice"
    void show(const TakenCode &);                 // of a counter-based one
    void copy(wxButton *);                        // that was pressed; it says so until the code changes

private:
    void tick(std::int64_t now);
    void show(Secret code);
    void say_beside(const wxString &);
    Otp otp_;
    std::shared_ptr<OtpTicker> ticker_;
    Secret code_;                                 // empty: none is shown
    std::int64_t step_ = -1;
    wxStaticText *text_ = nullptr, *beside_ = nullptr;
    Countdown *countdown_ = nullptr;
    wxWeakRef<wxButton> copied_;
};

// This machine's time, and the correction. Stands above the codes of a page.
class OtpTimeBar : public wxPanel {
public:
    // `changed` runs after the click, when there is another correction.
    OtpTimeBar(wxWindow *parent, std::shared_ptr<OtpTicker>, std::function<void()> changed);
    ~OtpTimeBar() override;
    OtpTimeBar(const OtpTimeBar &) = delete;
    OtpTimeBar &operator=(const OtpTimeBar &) = delete;
    OtpTimeBar(OtpTimeBar &&) = delete;
    OtpTimeBar &operator=(OtpTimeBar &&) = delete;

    // Its owner breaks the lines, because it knows how much room there is.
    wxStaticText *hint() const { return hint_; }
    static wxString hint_text();

private:
    std::shared_ptr<OtpTicker> ticker_;
    wxStaticText *hint_ = nullptr;
};

// Asks for the correction. True when it is another one now.
bool ask_offset(wxWindow *);

} // namespace npw
