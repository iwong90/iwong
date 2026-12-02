###############################################################################
# Auto Identify ke NickServ (Format: IDENTIFY <nick> <password>)
###############################################################################

namespace eval ns_auth {
  # Nama layanan NickServ (biasanya "NickServ")
  variable nickserv "NickServ"

  # Password akun NickServ bot Eggdrop
  variable password "PASSWORD_BOT_ANDA"

  # Jeda waktu (dalam detik) setelah terhubung ke server sebelum kirim IDENTIFY
  variable delay 3

  # Aktifkan (1) atau nonaktifkan (0) identifikasi otomatis saat NOTICE dari NickServ
  variable on_notice 1
}

# Kirim perintah IDENTIFY <nick> <password>
proc ns_auth::send_identify {} {
  variable nickserv
  variable password
  set nick $::botnick

  if {$password eq "" || $password eq "PASSWORD_BOT_ANDA"} {
    putlog "\[ns_auth\] Password NickServ belum diatur."
    return
  }

  putquick "PRIVMSG $nickserv :IDENTIFY $nick $password"
  putlog "\[ns_auth\] Mengirim perintah IDENTIFY untuk nick '$nick' ke $nickserv."
}

# Event saat Eggdrop baru terhubung ke server IRC
bind evnt - init-server ns_auth::evnt_init_server
proc ns_auth::evnt_init_server {type} {
  variable delay
  after [expr {$delay * 1000}] [list ns_auth::send_identify]
}

# Opsional: tangkap NOTICE dari NickServ jika nick diminta identifikasi/terdaftar
bind notc - "*" ns_auth::notc_handler
proc ns_auth::notc_handler {nick uhost hand text dest} {
  variable nickserv
  variable on_notice

  if {!$on_notice} {
    return
  }

  if {[string equal -nocase $nick $nickserv]} {
    set low [string tolower $text]
    if {[string match "*identify*" $low] || [string match "*registered*" $low]} {
      ns_auth::send_identify
    }
  }
}

putlog "\[ns_auth\] Skrip auto-identify NickServ (IDENTIFY <nick> <password>) dimuat."
