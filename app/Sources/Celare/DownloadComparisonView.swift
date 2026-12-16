import SwiftUI

/// Only shown after an explicit comparison. The ordinary menu stays
/// focused on the selected connection and the latest response times.
struct DownloadComparisonView: View {
    let pair: DownloadComparison
    let dismiss: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 5) {
                if pair.results == nil {
                    Spinner().scaleEffect(0.7).frame(width: 12, height: 12)
                    Text("Testing downloads…")
                } else {
                    Text("Download results")
                }
                Spacer()
                Button(action: dismiss) {
                    if pair.results == nil {
                        Text("Cancel").font(.system(size: 12, weight: .medium))
                    } else {
                        Image(systemName: "xmark").font(.system(size: 10, weight: .semibold))
                            .frame(width: 17, height: 17)
                    }
                }
                .buttonStyle(HoverRaiseStyle(horizontal: 4, vertical: 2))
                .accessibilityLabel(pair.results == nil ? "Cancel comparison" : "Dismiss results")
                .help(pair.results == nil ? "Stop both tests" : "Dismiss results")
            }
            .font(.system(size: 12, weight: .semibold))
            if let results = pair.results {
                ForEach(results, id: \.node) { result in
                    HStack(spacing: 9) {
                        Text(verbatim: result.node)
                            .font(.system(size: 12, weight: .medium))
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer(minLength: 0)
                        Text("\(result.success)/\(result.samples.count)")
                            .foregroundStyle(Palette.muted)
                            .accessibilityLabel("\(result.success) of \(result.samples.count) complete")
                        Text(result.rate)
                            .foregroundStyle(result.success > 0 ? Palette.ink : Palette.muted)
                            .frame(minWidth: 84, alignment: .trailing)
                    }
                    .font(.system(size: 12).monospacedDigit())
                    .accessibilityElement(children: .combine)
                    .accessibilityHint(Text(verbatim: result.comparisonDetails))
                    .help(result.node + "\n" + result.summary + "\n" + result.comparisonDetails)
                }
            }
        }
        .padding(.horizontal, 6)
        .padding(.top, 9)
        .help("Three 1 MB requests via Cloudflare per saved profile. Your VPN stays connected.")
    }
}

/// Switching the system tunnel is distinct from measuring two profiles.
struct TrialPrompt: View {
    let model: AppModel
    let candidate: NodeView

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(verbatim: "Switch to " + candidate.name + " for 1 minute?")
                .lineLimit(2).truncationMode(.middle)
                .font(.system(size: 12, weight: .semibold))
                .help(candidate.name)
            Text("Switching can interrupt downloads. Choose Keep within a minute to stay.")
                .font(.system(size: 12))
                .foregroundStyle(Palette.muted)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("Cancel") { model.trialCandidate = nil }
                    .buttonStyle(HoverRaiseStyle())
                Button("Switch") { Task { await model.startTrial(candidate) } }
                    .buttonStyle(RaisedButtonStyle(height: 25))
                    .disabled(!model.canTry(candidate))
            }
            .font(.system(size: 12, weight: .semibold))
        }
        .padding(.horizontal, 6)
        .padding(.top, 12)
    }
}
