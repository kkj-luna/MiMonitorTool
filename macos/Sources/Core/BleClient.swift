import CoreBluetooth
import Foundation

/// CoreBluetooth GATT client for the GProControl companion APK.
/// All delegates, requests and callbacks execute on the main queue.
final class BleClient: NSObject, CBCentralManagerDelegate, CBPeripheralDelegate {
    private final class Request {
        let command: CompanionProtocol.CommandName
        let data: Data
        let completion: (CompanionProtocol.Response?) -> Void
        var sent = 0
        var awaitingWrite = false
        var response: CompanionProtocol.Response?

        init(command: CompanionProtocol.CommandName, data: Data, completion: @escaping (CompanionProtocol.Response?) -> Void) {
            self.command = command
            self.data = data
            self.completion = completion
        }
    }

    private let serviceUUID = CBUUID(string: CompanionProtocol.serviceUUID)
    private let commandUUID = CBUUID(string: CompanionProtocol.commandUUID)
    private let responseUUID = CBUUID(string: CompanionProtocol.responseUUID)
    private var central: CBCentralManager?
    private var peripheral: CBPeripheral?
    private var commandChar: CBCharacteristic?
    private var responseChar: CBCharacteristic?
    private var token: String?
    private var preferredID: UUID?
    private var triedPreferred = false
    private var connectingToPreferred = false
    private var retryDelay: TimeInterval = 1
    private var timer: DispatchWorkItem?
    private var pending: [Request] = []
    private var inFlight: Request?
    private var lines = CompanionProtocol.LineBuffer()

    private(set) var status: TransportStatus = .stopped {
        didSet {
            if status != oldValue { onStatus?(status) }
        }
    }

    var onStatus: ((TransportStatus) -> Void)?
    var onRememberPeripheral: ((UUID) -> Void)?
    var onState: ((CompanionProtocol.Response) -> Void)?

    func start(token: String, preferredID: UUID?) {
        stop()
        guard CompanionProtocol.isValidToken(token) else {
            status = .invalidToken
            return
        }
        self.token = token
        self.preferredID = preferredID
        retryDelay = 1
        status = .waiting
        if let central {
            centralManagerDidUpdateState(central)
        } else {
            central = CBCentralManager(delegate: self, queue: .main, options: [CBCentralManagerOptionShowPowerAlertKey: false])
        }
    }

    func stop() {
        token = nil
        status = .stopped
        closeConnection()
    }

    func send(_ command: CompanionProtocol.Command, completion: @escaping (CompanionProtocol.Response?) -> Void) {
        guard status == .ready, command.name != .auth,
              let data = command.encodeData() else {
            completion(nil)
            return
        }
        pending.append(Request(command: command.name, data: data, completion: completion))
        sendNext()
    }

    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        guard token != nil else { return }
        switch central.state {
        case .poweredOn:
            switch status {
            case .scanning, .connecting, .authenticating, .ready, .retrying, .authFailed:
                return
            default:
                triedPreferred = false
                discover()
            }
        case .poweredOff: suspend(.poweredOff)
        case .unauthorized: suspend(.permissionDenied)
        case .unsupported: suspend(.unavailable)
        default: suspend(.waiting)
        }
    }

    private func suspend(_ newStatus: TransportStatus) {
        status = newStatus
        closeConnection()
    }

    private func discover() {
        guard token != nil, let central, central.state == .poweredOn else { return }
        if !triedPreferred, let preferredID {
            triedPreferred = true
            if let remembered = central.retrievePeripherals(withIdentifiers: [preferredID]).first,
               remembered.state != .disconnecting {
                connect(remembered, preferred: true)
                return
            }
        }
        status = .scanning
        central.scanForPeripherals(withServices: [serviceUUID])
        after(10) { [weak self] in self?.recover() }
    }

    func centralManager(
        _ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any], rssi RSSI: NSNumber
    ) {
        guard status == .scanning, peripheral.state != .disconnecting else { return }
        connect(peripheral, preferred: false)
    }

    private func connect(_ peripheral: CBPeripheral, preferred: Bool) {
        central?.stopScan()
        self.peripheral = peripheral
        peripheral.delegate = self
        connectingToPreferred = preferred
        status = .connecting
        after(8) { [weak self] in self?.recover() }
        if peripheral.state == .connected {
            peripheral.discoverServices([serviceUUID])
        } else {
            central?.connect(peripheral)
        }
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        guard self.peripheral === peripheral, status == .connecting else { return }
        peripheral.discoverServices([serviceUUID])
    }

    func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        if self.peripheral === peripheral { recover() }
    }

    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        if self.peripheral === peripheral { recover() }
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        guard self.peripheral === peripheral, status == .connecting else { return }
        guard error == nil, let service = peripheral.services?.first(where: { $0.uuid == serviceUUID }) else {
            recover()
            return
        }
        peripheral.discoverCharacteristics([commandUUID, responseUUID], for: service)
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        guard self.peripheral === peripheral, status == .connecting, service.uuid == serviceUUID else { return }
        guard error == nil,
              let cmd = service.characteristics?.first(where: { $0.uuid == commandUUID }),
              cmd.properties.contains(.write),
              let resp = service.characteristics?.first(where: { $0.uuid == responseUUID }),
              resp.properties.contains(.notify) else {
            recover()
            return
        }
        commandChar = cmd
        responseChar = resp
        peripheral.setNotifyValue(true, for: resp)
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        guard self.peripheral === peripheral, characteristic === responseChar else { return }
        guard error == nil, characteristic.isNotifying else {
            recover()
            return
        }
        guard let token, status == .connecting else { return }
        guard let clientNonce = CompanionProtocol.randomNonceHex(),
              let challengeData = CompanionProtocol.Command.authChallenge(clientNonce).encodeData() else {
            suspend(.authFailed)
            return
        }
        status = .authenticating
        pending.append(Request(command: .auth, data: challengeData) { [weak self] result in
            guard let self, let result, self.status == .authenticating else { return }
            guard result.ok,
                  let serverNonce = result.authNonce,
                  let serverProof = result.authProof,
                  let expectedServer = CompanionProtocol.serverAuthProofHex(
                      token: token, clientNonceHex: clientNonce, serverNonceHex: serverNonce),
                  CompanionProtocol.constantTimeEqual(serverProof, expectedServer) else {
                self.suspend(.authFailed)
                return
            }
            guard let clientProof = CompanionProtocol.clientAuthProofHex(
                      token: token, clientNonceHex: clientNonce, serverNonceHex: serverNonce),
                  let proofData = CompanionProtocol.Command.authProof(clientNonce, clientProof).encodeData() else {
                self.suspend(.authFailed)
                return
            }
            self.pending.append(Request(command: .auth, data: proofData) { [weak self] second in
                guard let self, let second, self.status == .authenticating else { return }
                guard second.ok else {
                    self.suspend(.authFailed)
                    return
                }
                self.retryDelay = 1
                self.connectingToPreferred = false
                self.preferredID = peripheral.identifier
                self.onRememberPeripheral?(peripheral.identifier)
                self.status = .ready
            })
            self.sendNext()
        })
        sendNext()
    }

    func peripheral(_ peripheral: CBPeripheral, didModifyServices invalidatedServices: [CBService]) {
        if self.peripheral === peripheral, invalidatedServices.contains(where: { $0.uuid == serviceUUID }) {
            recover()
        }
    }

    private func sendNext() {
        guard inFlight == nil, !pending.isEmpty else { return }
        inFlight = pending.removeFirst()
        after(6) { [weak self] in self?.recover() }
        writeNextChunk()
    }

    private func writeNextChunk() {
        guard let peripheral, let commandChar, let request = inFlight else { return }
        if request.sent == request.data.count {
            completeRequestIfReady()
            return
        }
        let chunkSize = min(
            peripheral.maximumWriteValueLength(for: .withoutResponse),
            peripheral.maximumWriteValueLength(for: .withResponse)
        )
        guard chunkSize > 0 else {
            recover()
            return
        }
        let end = min(request.sent + chunkSize, request.data.count)
        let chunk = request.data.subdata(in: request.sent..<end)
        request.sent = end
        request.awaitingWrite = true
        peripheral.writeValue(chunk, for: commandChar, type: .withResponse)
    }

    func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic, error: Error?) {
        guard self.peripheral === peripheral, characteristic === commandChar, let request = inFlight else { return }
        guard error == nil else {
            recover()
            return
        }
        request.awaitingWrite = false
        writeNextChunk()
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard self.peripheral === peripheral, characteristic === responseChar else { return }
        guard error == nil, let value = characteristic.value else {
            recover()
            return
        }
        for line in lines.append(value) {
            guard let update = CompanionProtocol.Response.decode(line) else { continue }
            if let request = inFlight, request.command == update.cmd, request.response == nil {
                request.response = update
                completeRequestIfReady()
            } else if status == .ready, update.cmd == .state, update.ok {
                onState?(update)
            }
        }
    }

    private func completeRequestIfReady() {
        guard let request = inFlight, let response = request.response,
              request.sent == request.data.count, !request.awaitingWrite else { return }
        timer?.cancel()
        inFlight = nil
        request.completion(response)
        sendNext()
    }

    private func after(_ seconds: TimeInterval, _ action: @escaping () -> Void) {
        timer?.cancel()
        let work = DispatchWorkItem(block: action)
        timer = work
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds, execute: work)
    }

    private func recover() {
        let tryScanNow = connectingToPreferred
        if status == .ready { triedPreferred = false }
        suspend(.retrying)
        if tryScanNow {
            discover()
        } else {
            after(retryDelay) { [weak self] in self?.discover() }
            retryDelay = min(retryDelay * 2, 30)
        }
    }

    private func closeConnection() {
        timer?.cancel()
        timer = nil
        central?.stopScan()
        if let peripheral {
            peripheral.delegate = nil
            self.peripheral = nil
            central?.cancelPeripheralConnection(peripheral)
        }
        commandChar = nil
        responseChar = nil
        connectingToPreferred = false
        lines.reset()

        let abandoned = [inFlight].compactMap { $0 } + pending
        inFlight = nil
        pending.removeAll()
        for request in abandoned { request.completion(nil) }
    }
}
