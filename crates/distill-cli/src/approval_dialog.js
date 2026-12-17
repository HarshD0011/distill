/* macOS JavaScript for Automation. User data arrives only as JSON on stdin. */
ObjC.import('AppKit');
ObjC.import('Foundation');

function run(argv) {
    var input = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
    var data = JSON.parse(ObjC.unwrap($.NSString.alloc.initWithDataEncoding(input, $.NSUTF8StringEncoding)));
    var app = $.NSApplication.sharedApplication;
    app.setActivationPolicy(1); // Accessory application: no temporary Dock icon.
    Reflect.get(app, 'finishLaunching');
    var alert = $.NSAlert.alloc.init;
    alert.messageText = 'Allow this critical command?';
    var reason = String(data.reason || 'Distill marked this command as critical.');
    var reasonLine = reason.match(/(?:^|\n)Reason: ([^\n]+)/);
    var summary = data.explanation || (reasonLine ? reasonLine[1] : reason.split('\n')[0]);
    // Full text remains available in Details; long model replies cannot enlarge the alert.
    if (summary.length > 180) summary = summary.slice(0, 177) + '…';
    alert.informativeText = data.explanation ? 'AI explanation: ' + summary : summary;
    alert.alertStyle = 2;
    alert.icon = $.NSImage.imageNamed('NSCaution');
    alert.addButtonWithTitle("Don't Allow");
    alert.addButtonWithTitle('Allow Once');
    var block = alert.buttons.objectAtIndex(0);
    var allow = alert.buttons.objectAtIndex(1);

    var width = 340;
    var detailsHeight = 140;
    var expanded = false;
    function label(text, secondary) {
        var field = $.NSTextField.alloc.initWithFrame($.NSMakeRect(0, 0, width, 16));
        field.stringValue = text;
        field.font = $.NSFont.systemFontOfSize(11);
        field.textColor = secondary ? $.NSColor.secondaryLabelColor : $.NSColor.labelColor;
        field.editable = false;
        field.selectable = true;
        field.bezeled = false;
        field.drawsBackground = false;
        return field;
    }
    function textArea(text, code) {
        var scroll = $.NSScrollView.alloc.initWithFrame($.NSMakeRect(0, 0, width, 30));
        scroll.hasVerticalScroller = true;
        scroll.autohidesScrollers = true;
        scroll.borderType = code ? 1 : 0;
        scroll.drawsBackground = code;
        if (code) scroll.backgroundColor = $.NSColor.textBackgroundColor;
        var view = $.NSTextView.alloc.initWithFrame($.NSMakeRect(0, 0, width - 2, 30));
        view.editable = false;
        view.selectable = true;
        view.richText = false;
        view.drawsBackground = code;
        if (code) view.backgroundColor = $.NSColor.textBackgroundColor;
        view.textColor = $.NSColor.labelColor;
        view.font = code ? $.NSFont.userFixedPitchFontOfSize(11) : $.NSFont.systemFontOfSize(11);
        view.textContainerInset = $.NSMakeSize(6, 6);
        view.textContainer.lineFragmentPadding = 0;
        view.verticallyResizable = true;
        view.horizontallyResizable = false;
        view.autoresizingMask = 2;
        view.textContainer.containerSize = $.NSMakeSize(width - 14, 1000000);
        view.textContainer.widthTracksTextView = true;
        view.string = text;
        view.layoutManager.ensureLayoutForTextContainer(view.textContainer);
        var textHeight = Math.ceil(Number(view.layoutManager.usedRectForTextContainer(view.textContainer).size.height)) + 12;
        view.setFrameSize($.NSMakeSize(width - 2, Math.max(30, textHeight)));
        scroll.documentView = view;
        return {scroll:scroll, text:view, height:textHeight};
    }
    var command = textArea(data.command, true);
    var commandHeight = Math.max(30, Math.min(72, command.height));
    var commandLabel = label('Command', true);
    var directory = label('In ' + data.cwd, true);
    directory.cell.lineBreakMode = 5; // NSLineBreakByTruncatingMiddle; full path is in Details.
    directory.cell.usesSingleLineMode = true;
    directory.toolTip = data.cwd;
    var detailText = 'Working directory\n' + data.cwd + '\n\nWhy Distill paused\n' + reason;
    if (data.explanation) detailText += '\n\nAI explanation · GPT-6 Luna\n' + data.explanation;
    if (data.description_unavailable) detailText += '\n\nAI explanation unavailable. Review the static findings above.';
    detailText += '\n\nApproval applies only to this exact invocation. This request expires after 2 minutes.';
    var details = textArea(detailText, false);
    var content = $.NSView.alloc.initWithFrame($.NSMakeRect(0, 0, width, 1));
    var disclosure = $.NSButton.alloc.initWithFrame($.NSMakeRect(0, 0, 14, 18));
    disclosure.setButtonType(1); // NSPushOnPushOffButton.
    disclosure.bezelStyle = 5; // NSDisclosureBezelStyle: the native disclosure triangle.
    disclosure.title = '';
    disclosure.toolTip = 'Show the full directory, findings, and explanation';
    disclosure.setAccessibilityLabel('Details');
    var disclosureLabel = $.NSButton.alloc.initWithFrame($.NSMakeRect(18, 0, 60, 18));
    disclosureLabel.title = 'Details';
    disclosureLabel.bordered = false;
    disclosureLabel.font = $.NSFont.systemFontOfSize(11);
    disclosureLabel.alignment = 0;
    var window;
    function layout(open) {
        expanded = open;
        var oldFrame = window ? window.frame : null;
        var height = 64 + commandHeight + (expanded ? detailsHeight + 8 : 0);
        content.setFrameSize($.NSMakeSize(width, height));
        var y = height - 14;
        commandLabel.setFrameOrigin($.NSMakePoint(0, y));
        y -= commandHeight + 4;
        command.scroll.setFrame($.NSMakeRect(0, y, width, commandHeight));
        y -= 22;
        directory.setFrameOrigin($.NSMakePoint(0, y));
        y -= 24;
        disclosure.setFrameOrigin($.NSMakePoint(0, y));
        disclosureLabel.setFrameOrigin($.NSMakePoint(18, y));
        details.scroll.hidden = !expanded;
        details.scroll.setFrame($.NSMakeRect(0, 0, width, detailsHeight));
        disclosure.state = expanded ? 1 : 0;
        Reflect.get(alert, 'layout');
        // Keep consent explicit after every relayout, including disclosure toggles.
        block.keyEquivalent = '\u001b';
        allow.keyEquivalent = '';
        if (oldFrame) window.setFrameOrigin($.NSMakePoint(oldFrame.origin.x, oldFrame.origin.y + oldFrame.size.height - window.frame.size.height));
    }
    ObjC.registerSubclass({
        name:'DistillApprovalDisclosure',
        superclass:'NSObject',
        methods:{
            'toggleDetails:':{types:['void',['id']], implementation:function(sender) { layout(Number(sender.state) === 1); }},
            'toggleDetailsLabel:':{types:['void',['id']], implementation:function() { layout(!expanded); }}
        }
    });
    var actions = $.DistillApprovalDisclosure.alloc.init;
    disclosure.target = actions;
    disclosure.action = 'toggleDetails:';
    disclosureLabel.target = actions;
    disclosureLabel.action = 'toggleDetailsLabel:';
    [commandLabel, command.scroll, directory, disclosure, disclosureLabel, details.scroll].forEach(function(view) {
        content.addSubview(view);
    });
    alert.accessoryView = content;
    window = alert.window;
    layout(false);

    // Read-only native layout probe; never shows a dialog or grants consent.
    if (argv[0] === '--check-layout') {
        function dimensions() {
            return {width:Number(window.frame.size.width), height:Number(window.frame.size.height), accessoryHeight:Number(content.frame.size.height)};
        }
        var collapsed = dimensions();
        disclosure.performClick(null);
        var opened = dimensions();
        var disclosureWorks = expanded && !details.scroll.hidden;
        disclosureLabel.performClick(null);
        return JSON.stringify({
            width:width, collapsed:collapsed, expanded:opened, collapsedAgain:dimensions(),
            commandHeight:commandHeight, disclosureWorks:disclosureWorks && !expanded && details.scroll.hidden,
            commandPreserved:ObjC.unwrap(command.text.string) === data.command,
            directoryPreserved:ObjC.unwrap(details.text.string).indexOf(data.cwd) !== -1,
            reasonPreserved:ObjC.unwrap(details.text.string).indexOf(reason) !== -1,
            explanationPreserved:!data.explanation || ObjC.unwrap(details.text.string).indexOf(data.explanation) !== -1,
            buttons:[ObjC.unwrap(block.title), ObjC.unwrap(allow.title)],
            blockKey:ObjC.unwrap(block.keyEquivalent), allowKey:ObjC.unwrap(allow.keyEquivalent), hasDefault:typeof window.defaultButtonCell.isEqual === 'function'
        });
    }
    window.level = 8;
    window.collectionBehavior = 1 | 256;
    window.hidesOnDeactivate = false;
    Reflect.get(window, 'center');
    app.activateIgnoringOtherApps(true);
    window.makeKeyAndOrderFront(null);
    Reflect.get(window, 'orderFrontRegardless');
    return Number(alert.runModal) === 1001 ? 'DISTILL_APPROVED_ONCE' : 'DISTILL_DENIED';
}
