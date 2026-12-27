// SPDX-License-Identifier: BSD-3-Clause
#include "otp_view.hpp"
#include "messages.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <wx/dcbuffer.h>
#include <wx/graphics.h>
#include <wx/wrapsizer.h>

namespace npw {
namespace {

wxColour warning_colour() { return mix(card_colour(), wxColour(240, 140, 0), 0.3); }

} // namespace

// ---- once a second ----

OtpTicker::OtpTicker(wxWindow *seen) : seen_(seen), timer_(this) {
    Bind(wxEVT_TIMER, [this](wxTimerEvent &) { tick(); });
    wxGetTopLevelParent(seen)->Bind(wxEVT_ICONIZE, &OtpTicker::on_iconize, this);     // ends together with this object
}

void OtpTicker::on_iconize(wxIconizeEvent &e) {
    e.Skip();
    if (!e.IsIconized()) wake();
}

bool OtpTicker::visible() const {
    const auto *top = dynamic_cast<const wxTopLevelWindow *>(wxGetTopLevelParent(seen_));
    return seen_->IsShownOnScreen() && !(top && top->IsIconized());
}

void OtpTicker::add(const void *who, std::function<void(std::int64_t)> f) {
    f(OtpClock::get().now());
    listeners_.push_back({who, std::move(f)});
    wake();
}

void OtpTicker::remove(const void *who) {
    std::erase_if(listeners_, [who](const Listener &l) { return l.who == who; });
    if (listeners_.empty()) timer_.Stop();
}

void OtpTicker::wake() {
    if (!timer_.IsRunning() && !listeners_.empty()) timer_.StartOnce(1);      // not here: this may be a paint event
}

void OtpTicker::tick() {
    if (listeners_.empty() || !visible()) { timer_.Stop(); return; }
    const std::int64_t now = OtpClock::get().now();
    for (const Listener &l : listeners_) l.call(now);
    // Just after the next full second, so that the display changes with the clock.
    const auto part = std::chrono::system_clock::now().time_since_epoch() % std::chrono::seconds(1);
    timer_.StartOnce(1005 - static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(part).count()));
}

// ---- the countdown ----

Countdown::Countdown(wxWindow *parent, std::shared_ptr<OtpTicker> ticker)
    : wxWindow(parent, wxID_ANY, wxDefaultPosition, parent->FromDIP(wxSize(22, 22))), ticker_(std::move(ticker)) {
    SetMinSize(GetSize());
    SetBackgroundStyle(wxBG_STYLE_PAINT);
    SetCanFocus(false);
    Bind(wxEVT_PAINT, &Countdown::paint, this);
}

void Countdown::set(int left, int whole) {
    left_ = left;
    whole_ = std::max(1, whole);
    Refresh();
}

void Countdown::paint(wxPaintEvent &) {
    wxAutoBufferedPaintDC dc(this);
    dc.SetBackground(GetParent()->GetBackgroundColour());
    dc.Clear();
    ticker_->wake();
    const std::unique_ptr<wxGraphicsContext> gc(wxGraphicsContext::Create(dc));
    if (!gc || left_ <= 0) return;
    const double size = GetClientSize().x, middle = size / 2, r = middle - 1;
    const wxColour full = left_ <= kSoon ? wxColour(200, 40, 40) : wxSystemSettings::GetColour(wxSYS_COLOUR_HIGHLIGHT);
    gc->SetPen(*wxTRANSPARENT_PEN);
    gc->SetBrush(mix(GetParent()->GetBackgroundColour(), full, 0.25));
    gc->DrawEllipse(middle - r, middle - r, 2 * r, 2 * r);
    gc->SetBrush(full);
    constexpr double kTurn = 2 * M_PI;
    const double part = std::min(1.0, static_cast<double>(left_) / whole_);
    if (part >= 1) { gc->DrawEllipse(middle - r, middle - r, 2 * r, 2 * r); return; }
    wxGraphicsPath pie = gc->CreatePath();
    pie.MoveToPoint(middle, middle);
    pie.AddLineToPoint(middle + r * std::sin(kTurn * (1 - part)), middle - r * std::cos(kTurn * (1 - part)));
    pie.AddArc(middle, middle, r, kTurn * (0.75 - part), kTurn * 0.75, true);
    pie.CloseSubpath();
    gc->FillPath(pie);
}

// ---- one code ----

OtpView::OtpView(wxWindow *parent, Otp otp, std::shared_ptr<OtpTicker> ticker, int bigger)
    : wxPanel(parent), otp_(std::move(otp)), ticker_(std::move(ticker)) {
    if (parent->UseBgCol()) SetBackgroundColour(parent->GetBackgroundColour());
    auto *h = new wxBoxSizer(wxHORIZONTAL);
    text_ = label(this, "", bigger, true);
    // Every code has the same width, and 1 and l look different.
    wxFont f = text_->GetFont();
    f.SetFamily(wxFONTFAMILY_TELETYPE);
    f.SetFaceName("Noto Sans Mono");
    text_->SetFont(f);
    // Measured with other digits, because wxWidgets would keep what it measures.
    text_->SetMinSize(text_->GetTextExtent(wxString('0', grouped(Secret(static_cast<std::size_t>(otp_.digits()))).size())) + FromDIP(wxSize(4, 2)));
    h->Add(text_, 0, wxALIGN_CENTER_VERTICAL);
    if (timed()) h->Add(countdown_ = new Countdown(this, ticker_), 0, wxALIGN_CENTER_VERTICAL | wxLEFT, FromDIP(14));
    beside_ = label(this, "", 0, false, true);
    h->Add(beside_, 0, wxALIGN_CENTER_VERTICAL | wxLEFT, FromDIP(8));
    SetSizer(h);
    show(Secret());
    if (timed()) ticker_->add(this, [this](std::int64_t now) { tick(now); });
}

OtpView::~OtpView() { ticker_->remove(this); }

wxString OtpView::whose() const {
    wxString out = U(otp_.issuer());
    if (!otp_.account().empty()) out += (out.empty() ? wxString() : U(" · ")) + U(otp_.account());
    return out;
}

void OtpView::tick(std::int64_t now) {
    if (now < 0) {                                // the correction, or the board, says it is before 1970
        step_ = -1;
        show(Secret());
        countdown_->set(0, 1);
        say_beside(tr("No code: the time is wrong."));
        return;
    }
    if (const std::int64_t step = now / otp_.period(); step != step_) {
        step_ = step;
        show(otp_.code_at(now));
    }
    const int left = otp_.seconds_left(now);
    countdown_->set(left, otp_.period());
    say_beside(wxString::Format(tr("%d s"), left));
}

void OtpView::say_beside(const wxString &text) {
    if (beside_->GetLabel() == text) return;
    beside_->SetLabel(text);
    if (GetBestSize().x > GetSize().x) GetParent()->Layout();       // the card has to give it more room
    Layout();
}

void OtpView::show(const TakenCode &taken) {
    show(taken.code.clone());
    say_beside(wxString::Format(tr("Code no. %s"), U(std::to_string(taken.counter))));
}

void OtpView::show(Secret code) {
    code_ = std::move(code);
    set_secret(text_, code_.empty() ? hidden_code(otp_.digits()) : grouped(code_));
    if (copied_) copied_->SetLabel(tr("Copy"));
    copied_ = nullptr;
    Layout();
}

void OtpView::copy(wxButton *b) {
    if (code_.empty()) {
        throw Complaint(timed() ? explain(OtpProblem::BadTime) : tr("There is no code yet. Press “Next code” first."));
    }
    if (!copy_secret(code_)) return;
    b->SetLabel(tr("Copied"));
    copied_ = b;
}

// ---- the clock ----

OtpTimeBar::OtpTimeBar(wxWindow *parent, std::shared_ptr<OtpTicker> ticker, std::function<void()> changed)
    : wxPanel(parent, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxBORDER_THEME | wxTAB_TRAVERSAL), ticker_(std::move(ticker)) {
    const bool corrected = OtpClock::get().offset() != 0;
    SetBackgroundColour(corrected ? warning_colour() : card_colour());
    auto *v = new wxBoxSizer(wxVERTICAL);
    auto *row = new wxWrapSizer(wxHORIZONTAL, wxREMOVE_LEADING_SPACES);
    row->Add(label(this, corrected ? tr("Corrected time for the codes:") : tr("This machine's time:")), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(6));
    auto *time = label(this, U(local_time_text(OtpClock::get().now())), 0, true);
    row->Add(time, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, FromDIP(12));
    // Through the program's queue and not this window's, because f() replaces this window.
    const auto after = [me = wxWeakRef<wxWindow>(this), f = std::move(changed)] {
        wxApp::GetInstance()->CallAfter([me, f] { if (me) f(); });
    };
    auto *correct = button(this, corrected ? tr("Change…") : tr("Correct…"));
    correct->Bind(wxEVT_BUTTON, [this, after](wxCommandEvent &) { if (ask_offset(this)) after(); });
    row->Add(correct, 0, wxRIGHT, FromDIP(8));
    if (corrected) {
        auto *off = button(this, tr("Turn off"));
        off->Bind(wxEVT_BUTTON, [after](wxCommandEvent &) { OtpClock::get().set_offset(0); after(); });
        row->Add(off);
    }
    v->Add(row, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, FromDIP(10));
    hint_ = label(this, hint_text(), -1, false, !corrected);
    v->Add(hint_, 0, wxALL, FromDIP(10));
    SetSizer(v);
    ticker_->add(this, [time](std::int64_t now) { time->SetLabel(U(local_time_text(now))); });
}

OtpTimeBar::~OtpTimeBar() { ticker_->remove(this); }

wxString OtpTimeBar::hint_text() {
    const std::int64_t off = OtpClock::get().offset();
    if (off != 0) return wxString::Format(tr("This machine's clock is corrected by %s for all codes, until the program closes."), U(offset_text(off)));
    if (surely_wrong(OtpClock::machine())) return tr("This clock is certainly wrong, and so are the codes. Correct the time first.");
    return tr("Codes depend on the time. If this clock is half a minute off, they are refused. Compare it with a phone.");
}

bool ask_offset(wxWindow *parent) {
    wxDialog d(wxGetTopLevelParent(parent), wxID_ANY, tr("Correct the time for codes"), wxDefaultPosition, wxDefaultSize, wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER);
    const int m = d.FromDIP(14);
    auto *v = new wxBoxSizer(wxVERTICAL);
    const auto text = [&](const wxString &s) {
        auto *t = label(&d, s);
        t->Wrap(d.FromDIP(540));
        v->Add(t, 0, wxLEFT | wxRIGHT | wxTOP, m);
    };
    text(tr("Without a network, this machine has only the clock on its board. When that is half a minute off, the codes are wrong and the web site refuses them."));
    text(tr("Type the time that a phone shows, a little ahead, and press “It is this time now” at that moment. Or type the correction in seconds."));

    auto *g = new wxFlexGridSizer(2, d.FromDIP(10), d.FromDIP(12));
    g->AddGrowableCol(1);
    const auto name = [&](const wxString &s) { g->Add(label(&d, s), 0, wxALIGN_CENTER_VERTICAL); };
    name(tr("This machine's time"));
    auto *machine = label(&d, "", 0, true);
    g->Add(machine, 0, wxALIGN_CENTER_VERTICAL);
    name(tr("Right time, in the same time zone"));
    auto *row = new wxBoxSizer(wxHORIZONTAL);
    auto *right = new wxTextCtrl(&d, wxID_ANY, U(local_time_text(OtpClock::get().now()).substr(0, 19)), wxDefaultPosition, d.FromDIP(wxSize(190, -1)));
    auto *now_button = button(&d, tr("It is this time now"));
    row->Add(right, 1, wxALIGN_CENTER_VERTICAL | wxRIGHT, d.FromDIP(8));
    row->Add(now_button, 0, wxALIGN_CENTER_VERTICAL);
    g->Add(row, 1, wxEXPAND);
    name(tr("Correction in seconds"));
    auto *seconds = new wxTextCtrl(&d, wxID_ANY, U(std::to_string(OtpClock::get().offset())));
    g->Add(seconds, 1, wxEXPAND);
    name(tr("The codes will use"));
    auto *result = label(&d, "", 0, true);
    g->Add(result, 0, wxALIGN_CENTER_VERTICAL);
    v->Add(g, 0, wxEXPAND | wxALL, m);
    text(tr("The correction is for all codes. It does not change this machine's clock, is not saved, and ends when the program closes."));
    v->Add(d.CreateButtonSizer(wxOK | wxCANCEL), 0, wxEXPAND | wxALL, d.FromDIP(12));
    if (auto *ok = d.FindWindow(wxID_OK)) ok->SetLabel(tr("Use this correction"));
    if (auto *no = d.FindWindow(wxID_CANCEL)) no->SetLabel(tr("Cancel"));
    d.SetSizerAndFit(v);
    d.SetMinSize(d.GetSize());
    d.CentreOnParent();

    const auto typed = [&] { return parse_offset(S(seconds->GetValue())); };
    const auto update = [&](std::int64_t) {
        machine->SetLabel(U(local_time_text(OtpClock::machine())));
        const auto by = typed();
        result->SetLabel(by ? U(local_time_text(OtpClock::machine() + *by)) : tr("Write a whole number, such as 30 or -30."));
    };
    OtpTicker ticker(&d);
    ticker.add(&d, update);
    seconds->Bind(wxEVT_TEXT, [&](wxCommandEvent &) { update(0); });
    now_button->Bind(wxEVT_BUTTON, [&](wxCommandEvent &) {
        const std::int64_t machine_now = OtpClock::machine();
        if (const auto t = parse_local_time(S(right->GetValue()), machine_now)) {
            seconds->SetValue(U(std::to_string(*t - machine_now)));
            if (auto *ok = d.FindWindow(wxID_OK)) ok->SetFocus();        // Enter finishes it
        } else say(&d, tr("This is not a time. Write it like 16:05:00, or with the date like 2026-12-26 16:05:00."), wxICON_WARNING);
    });
    std::int64_t chosen = 0;
    d.Bind(wxEVT_BUTTON, [&](wxCommandEvent &) {
        if (const auto by = typed()) { chosen = *by; d.EndModal(wxID_OK); }
        else say(&d, tr("The correction is not a whole number. Write the seconds, such as 30 or -30."), wxICON_WARNING);
    }, wxID_OK);
    right->SetFocus();
    if (d.ShowModal() != wxID_OK) return false;
    const std::int64_t before = OtpClock::get().offset();
    OtpClock::get().set_offset(chosen);
    return OtpClock::get().offset() != before;
}

} // namespace npw
