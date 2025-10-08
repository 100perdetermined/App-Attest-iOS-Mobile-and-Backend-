//
//  ContentView.swift
//  CensusPOC
//
//  Created by cdac on 01/10/25.
//

import SwiftUI
import DeviceCheck
import CryptoKit

struct ContentView: View {
    @StateObject private var vm = AppAttestViewModel()
    @State private var challengeText: String = "POC-Challenge"
    @State private var username: String = ""
    @State private var password: String = ""
    
    var body: some View {
        NavigationView {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Circle()
                        .fill(vm.isSupported() ? Color.green : Color.red)
                        .frame(width: 10, height: 10)
                    Text(vm.isSupported() ? "App Attest Supported" : "Not Supported")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                
                HStack {
                    TextField("Challenge (will be SHA256)", text: $challengeText)
                        .textFieldStyle(.roundedBorder)
                    Button("Reset") { challengeText = "POC-Challenge" }
                }
                
                HStack {
                    TextField("Backend URL", text: $vm.backendURL)
                        .textFieldStyle(.roundedBorder)
                    Button("Test") {
                        Task { await vm.testBackendConnection() }
                    }
                    .disabled(vm.backendURL.isEmpty)
                }
                
                HStack {
                    TextField("Username", text: $username)
                        .textFieldStyle(.roundedBorder)
                    SecureField("Password", text: $password)
                        .textFieldStyle(.roundedBorder)
                    Button("Register Public") {
                        Task { await vm.registerPublic(username: username, password: password) }
                    }
                    .disabled(username.isEmpty || password.isEmpty)
                }
                
                HStack(spacing: 12) {
                    Button("Generate Key") {
                        Task { await vm.generateKey() }
                    }
                    .buttonStyle(.borderedProminent)
                    
                    Button("Attest Key") {
                        Task { await vm.attestKey(challenge: sha256(challengeText), username: username, password: password) }
                    }
                    .disabled(vm.keyId == nil)
                    
                    Button("Make Assertion") {
                        Task { await vm.generateAssertion(challenge: sha256(challengeText)) }
                    }
                    .disabled(vm.keyId == nil)
                }
                
                HStack(spacing: 12) {
                    Button("Test Signing") {
                        Task { await vm.testSecureSigning(username: username, password: password) }
                    }
                    .disabled(vm.keyId == nil)
                }
                
                if let keyId = vm.keyId {
                    Text("keyId: \(keyId)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
                
                Divider()
                Text("Logs")
                    .font(.headline)
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 6) {
                        ForEach(Array(vm.statusLines.enumerated()), id: \.offset) { _, line in
                            Text(line)
                                .font(.caption)
                                .textSelection(.enabled)
                        }
                    }
                }
            }
            .padding()
            .navigationTitle("App Attest POC")
        }
    }
    
    private func sha256(_ text: String) -> Data {
        let data = Data(text.utf8)
        #if canImport(CryptoKit)
        #endif
        if let digest = _sha256(data) { return digest }
        return data // fallback for simulators without CryptoKit; backend should not rely on this
    }
    
    private func _sha256(_ data: Data) -> Data? {
        #if canImport(CryptoKit)
        let digest = SHA256.hash(data: data)
        return Data(digest)
        #else
        return nil
        #endif
    }
}

#Preview {
    ContentView()
}
