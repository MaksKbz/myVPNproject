package com.makskbz.myvpnproject.vpn

/**
 * BankExclusionList — VPN_KBZMAX v4.5 CIS-MAX
 *
 * Default list of CIS (Russia & Kazakhstan) banking, payment, and government
 * Android application packages excluded from TUN in default (disallowed) mode.
 *
 * Rationale (210-ФЗ antifraud rules effective March 1, 2027):
 *   - Banking apps run device-integrity and network-anomaly checks and may
 *     block transfers or flag accounts when their traffic traverses a local
 *     DPI-bypass tunnel or foreign/non-ISP DNS path.
 *   - Keeping banking & government apps completely outside VpnService TUN
 *     preserves native ISP routing, avoids false-positive antifraud triggers,
 *     and prevents Gosuslugi / eGov / banking logins from failing.
 */
object BankExclusionList {

    val SYSTEM_ESSENTIALS: List<String> = listOf(
        "com.google.android.gms",
        "com.google.android.gsf",
        "com.android.vending"
    )

    val CIS_BANKING_AND_GOV_PACKAGES: List<String> = listOf(
        // Russia — major banks & payment apps
        "ru.sberbankmobile",
        "ru.sberbank.sberbankid",
        "com.idamob.tinkoff.android",       // T-Bank (Tinkoff)
        "ru.vtb24.mobilebanking.android",   // VTB Online
        "ru.alfabank.mobile.android",       // Alfa-Bank
        "ru.gazprombank.android.mobilebank.app",
        "ru.raiffeisennews",                // Raiffeisen
        "ru.sovcomcard.halva.v1",           // Sovcombank / Halva
        "ru.ozon.fintech.finance",          // Ozon Bank
        "com.yandex.bank",                  // Yandex Pay / Bank
        "ru.mts.bank",                      // MTS Bank
        "ru.pochtabank.dbo",                // Pochta Bank
        "ru.rshb.dbo",                      // Rosselkhozbank
        "ru.mkb.mobile",                    // MKB
        "ru.psbank.mobile",                 // PSB
        "ru.openbank.mobile",               // Otkritie
        "ru.nspk.mirpay",                   // Mir Pay
        "ru.nspk.sbpay",                    // SBPey
        "ru.rostel",                        // Gosuslugi
        "ru.gosuslugi.pos",                 // Gosuslugi Reshaem Vmeste
        "ru.mos.app",                       // Mos.ru
        "ru.fns.lkfl",                      // FNS Nalog

        // Kazakhstan — major banks & eGov
        "kz.kaspi.mobile",                  // Kaspi.kz
        "kz.kkb.homebank",                  // Halyk / Homebank
        "kz.ffin.bank",                     // Freedom Banker / SuperApp
        "kz.fortebank.android",             // ForteBank
        "kz.tsb.app24",                     // Jusan / Alatau City Bank
        "kz.bcc.starbanking",               // Bank CenterCredit
        "kz.eurasianbank.smartbank",        // Eurasian Bank
        "kz.bereke.mobile",                 // Bereke Bank
        "kz.nitec.egov.mobile"              // eGov Mobile
    )

    fun defaultDisallowedPackages(excludeBanks: Boolean): List<String> =
        if (excludeBanks) SYSTEM_ESSENTIALS + CIS_BANKING_AND_GOV_PACKAGES
        else SYSTEM_ESSENTIALS
}
