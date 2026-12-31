// SPDX-License-Identifier: BSD-3-Clause
// The part of the edit window for a one-time password.
#pragma once
#include "otp_view.hpp"

#include <functional>
#include <memory>
#include <optional>
#include <wx/scrolwin.h>

namespace npw {

class OtpEditor : public wxScrolledWindow {
public:
    OtpEditor(wxWindow *parent, bool read_only);
    ~OtpEditor() override;
    OtpEditor(const OtpEditor &) = delete;
    OtpEditor &operator=(const OtpEditor &) = delete;
    OtpEditor(OtpEditor &&) = delete;
    OtpEditor &operator=(OtpEditor &&) = delete;

    void load(const Secret &address);      // throws OtpError, and is empty then
    bool empty() const;                    // no key
    // The address to store. What nobody changed comes back byte for byte, so
    // that opening and saving leaves no version in the history. Throws OtpError
    // or Complaint.
    Secret content() const;
    wxString issuer() const;
    void on_change(std::function<void()> f) { change_told_ = std::move(f); }      // after the user changed something

private:
    enum Method : std::uint8_t { ByTime, ByCounter, Steam };       // in the order of the list
    Otp read() const;
    Otp::Fields fields() const;
    void show_fields(const Otp &);
    void take_address();                   // an address in the key field fills the other fields
    void method_changed();
    void changed();
    void preview();
    void rebuild_bar();

    const bool read_only_;
    std::function<void()> change_told_;
    std::optional<Otp> base_;              // where the settings came from that no field shows
    Secret stored_;                        // as load() got it
    Secret as_loaded_;                     // and as this window would write it
    int width_ = 0;
    std::size_t key_length_ = 0;           // before the last change, to notice a paste

    wxTextCtrl *key_ = nullptr, *issuer_ = nullptr, *account_ = nullptr, *period_ = nullptr, *counter_ = nullptr;
    wxChoice *method_ = nullptr, *hash_ = nullptr, *digits_ = nullptr;
    wxSizer *body_ = nullptr;
    wxPanel *numbers_ = nullptr;
    wxStaticText *step_name_ = nullptr, *problem_ = nullptr;
    std::shared_ptr<OtpTicker> ticker_;
    wxPanel *preview_ = nullptr;           // holds the code
    OtpTimeBar *bar_ = nullptr;
};

} // namespace npw
