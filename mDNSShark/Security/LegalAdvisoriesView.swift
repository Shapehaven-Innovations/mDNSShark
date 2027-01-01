// mDNSShark/Security/LegalAdvisoriesView.swift
import SwiftUI

/// Privacy, interpretation and attribution notes for the Security tab, pushed from Settings > About.
struct LegalAdvisoriesView: View {
    @ObservedObject var viewModel: SecurityViewModel

    var body: some View {
        List {
            BoxSection("Your data") {
                Label {
                    Text("Security checks run entirely on this device. Refresh CISA Data downloads CISA's public catalog and sends names of device makers seen on your network in the last 30 days to NIST's vulnerability database (NVD). Addresses, device names and scan results are not sent. Saved device names, notes and scan change history stay on this device and in your device backups, and can be deleted in Settings.")
                } icon: {
                    Image(systemName: "lock.shield.fill").foregroundColor(AppColors.secure)
                }
                Label {
                    Text("The last values each scanned device sent are saved on this device and in your device backups. They can be names, models, serial numbers, page text, login banners, cookies and the router's public internet address. An exported CSV or JSON device list contains them.")
                } icon: {
                    Image(systemName: "internaldrive").foregroundColor(.secondary)
                }
            }

            BoxSection("What findings mean") {
                Label {
                    Text("Findings flag exposed services and manufacturers with published advisories. mDNSShark does not confirm that a specific vulnerability is present on a device.")
                } icon: {
                    Image(systemName: "exclamationmark.shield.fill").foregroundColor(AppColors.warning)
                }
            }

            BoxSection("Data sources") {
                Link(destination: URL(string: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog")!) {
                    IconRowLabel("CISA Known Exploited Vulnerabilities (KEV) catalog", systemImage: "arrow.up.right.square")
                }
                Link(destination: URL(string: "https://nvd.nist.gov")!) {
                    IconRowLabel("NIST National Vulnerability Database (NVD)", systemImage: "arrow.up.right.square")
                }
                Link(destination: URL(string: "https://cwe.mitre.org/about/termsofuse.html")!) {
                    IconRowLabel("MITRE Common Weakness Enumeration (CWE)", systemImage: "arrow.up.right.square")
                }
                Text("This product uses the NVD API but is not endorsed or certified by the NVD.")
                    .font(.body)
            }

            BoxSection("Last refresh") {
                if let status = viewModel.threatDataStatus {
                    let summary = status.summary()
                    Text(summary.text)
                        .font(.body)
                        .foregroundColor(summary.isStale ? AppColors.warningText : .primary)
                } else {
                    Text("CISA exploit data: not yet loaded.")
                        .font(.body)
                }
            }
        }
        .boxList()
        .navigationTitle("Legal and Advisories")
        .navigationBarTitleDisplayMode(.inline)
    }
}
