enum RemoteSessionRecovery {
  ready,
  awaitingPeer,
  awaitingFrame;

  RemoteSessionRecovery onPeerInfo() =>
      this == awaitingPeer ? awaitingFrame : this;

  RemoteSessionRecovery onFrame() => this == awaitingFrame ? ready : this;
}

class RemoteSessionPermissions {
  const RemoteSessionPermissions({
    required this.active,
    required this.viewOnly,
    required this.keyboard,
    required this.clipboard,
    required this.files,
    this.independentFiles = false,
  });

  final bool active;
  final bool viewOnly;
  final bool keyboard;
  final bool clipboard;
  final bool files;
  final bool independentFiles;

  bool get canSendKeys => active && keyboard && !viewOnly;
  bool get canUseClipboard => canSendKeys && clipboard;
  // The upstream terminal opens a new connection. A grant for this
  // corporate desktop channel cannot authorize that separate connection.
  bool canOpenLegacyTerminal(
          {required bool corporate, required bool supported}) =>
      active && !viewOnly && !corporate && supported;

  bool canOpenCorporateTerminalBeta(
          {required bool corporate, required bool admitted}) =>
      active && corporate && admitted;

  bool get canTransferFiles =>
      active && files && (!viewOnly || independentFiles);
}
