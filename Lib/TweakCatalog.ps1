# Windows settings are independent of package removal. See THIRD_PARTY_NOTICES.md.
function Get-BBTweakCatalog {
    $cv = 'HKCU\Software\Microsoft\Windows\CurrentVersion'
    $advanced = "$cv\Explorer\Advanced"
    $content = "$cv\ContentDeliveryManager"
    $policy = 'HKLM\Software\Policies\Microsoft'
    $user = 'HKCU\Software\Policies\Microsoft\Windows'
    $machine = "$policy\Windows"
    $edge = "$policy\Edge"
    $localPolicy = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies'

    function New-SettingValue($Path, [string[]]$Names, $Value, $Kind='DWord') {
        foreach ($name in $Names) {
            [pscustomobject]@{ Path=$Path; Name=$name; Value=$Value; Kind=$Kind }
        }
    }
    function New-Preference($Id,$Name,[object[]]$Values,$Min=19041,$Max=0,$Warning='') {
        [pscustomobject]@{Id=$Id; Name=$Name; Group=$group; Values=$Values; Min=$Min; Max=$Max; Warning=$Warning}
    }

    $group = 'AI features'
    New-Preference DisableCopilot 'Turn off legacy Windows Copilot and hide its button' @(
        New-SettingValue "$machine\WindowsCopilot" TurnOffWindowsCopilot 1
        New-SettingValue "$user\WindowsCopilot" TurnOffWindowsCopilot 1
        New-SettingValue $advanced ShowCopilotButton 0
    ) 22621
    New-Preference DisableRecall 'Prevent Recall snapshots' @(
        New-SettingValue "$machine\WindowsAI" DisableAIDataAnalysis 1
        New-SettingValue "$user\WindowsAI" DisableAIDataAnalysis 1
    ) 26100
    New-Preference DisableClickToDo 'Turn off Click to Do' (New-SettingValue "$machine\WindowsAI" DisableClickToDo 1) 26100
    New-Preference DisableAISvcAutoStart 'Start the Windows AI service on demand' (
        New-SettingValue 'HKLM\SYSTEM\CurrentControlSet\Services\WSAIFabricSvc' Start 3
    ) 26100
    New-Preference DisablePaintAI 'Turn off AI tools in Paint' (
        New-SettingValue "$localPolicy\Paint" DisableCocreator,DisableGenerativeFill,DisableImageCreator,DisableGenerativeErase,DisableRemoveBackground 1
    ) 22621
    New-Preference DisableNotepadAI 'Turn off AI tools in Notepad' (
        New-SettingValue 'HKLM\Software\Policies\WindowsNotepad' DisableAIFeatures 1
    ) 22621
    New-Preference DisableEdgeAI 'Limit Copilot, writing assistance and local AI in Edge' @(
        New-SettingValue $edge CopilotCDPPageContext,CopilotPageContext,HubsSidebarEnabled,EdgeEntraCopilotPageContext,EdgeHistoryAISearchEnabled,ComposeInlineEnabled,NewTabPageBingChatEnabled 0
        New-SettingValue $edge GenAILocalFoundationalModelSettings 1
    ) 22621

    $group = 'Privacy and downloads'
    New-Preference DisableTelemetry 'Limit diagnostics, activity history, speech and ad tracking' @(
        New-SettingValue "$cv\AdvertisingInfo" Enabled 0
        New-SettingValue "$cv\Privacy" TailoredExperiencesWithDiagnosticDataEnabled 0
        New-SettingValue "$advanced" Start_TrackProgs 0
        New-SettingValue 'HKCU\Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy' HasAccepted 0
        New-SettingValue 'HKCU\Software\Microsoft\Input\TIPC' Enabled 0
        New-SettingValue "$policy\InputPersonalization" RestrictImplicitInkCollection,RestrictImplicitTextCollection 1
        New-SettingValue "$machine\System" PublishUserActivities,UploadUserActivities 0
        New-SettingValue "$machine\DataCollection" AllowTelemetry 1
        New-SettingValue $edge DiagnosticData,PersonalizationReportingEnabled 0
        New-SettingValue 'HKCU\Software\Microsoft\Siuf\Rules' NumberOfSIUFInPeriod 0
    )
    New-Preference DisableDeliveryOptimization 'Stop sharing updates with other PCs' (
        New-SettingValue "$machine\DeliveryOptimization" DODownloadMode 0
    )
    New-Preference DisableDeviceAutoAppDownload 'Prevent automatic device metadata and companion app downloads' (
        New-SettingValue "$machine\Device Metadata" PreventDeviceMetadataFromNetwork 1
    )
    $group = 'Recommendations and ads'
    New-Preference DisableSuggestions 'Block suggested installs, welcome tips and personalized offers' @(
        New-SettingValue $content SystemPaneSuggestionsEnabled,SoftLandingEnabled,SilentInstalledAppsEnabled 0
        foreach ($code in 310093,338388,338389,353698,338393,353694,353696) {
            New-SettingValue $content "SubscribedContent-${code}Enabled" 0
        }
        New-SettingValue $advanced Start_IrisRecommendations,ShowSyncProviderNotifications,Start_AccountNotifications 0
        New-SettingValue "$cv\UserProfileEngagement" ScoobeSystemSettingEnabled 0
        New-SettingValue "$cv\SystemSettings\AccountNotifications" EnableAccountNotifications 0
    )
    New-Preference DisableLockscreenTips 'Hide lock screen tips' (
        New-SettingValue $content SubscribedContent-338387Enabled,RotatingLockScreenOverlayEnabled 0
    )
    New-Preference DisableDesktopSpotlight 'Disable desktop Spotlight' (
        New-SettingValue "$user\CloudContent" DisableSpotlightCollectionOnDesktop 1
    ) 22621
    New-Preference DisableSettings365Ads 'Limit Microsoft 365 promotions in Settings' (
        New-SettingValue "$machine\CloudContent" DisableConsumerAccountStateContent 1
    ) 22000
    New-Preference DisableEdgeAds 'Hide shopping prompts and recommendations in Edge' @(
        New-SettingValue $edge NewTabPageContentEnabled,EdgeShoppingAssistantEnabled,ShowRecommendationsEnabled,DefaultBrowserSettingsCampaignEnabled 0
        New-SettingValue $edge NewTabPageHideDefaultTopSites 1
    )
    $group = 'Start and search'
    New-Preference DisableBing 'Hide Bing suggestions in Windows Search' (
        New-SettingValue "$user\Explorer" DisableSearchBoxSuggestions 1
    )
    New-Preference DisableStartRecommended 'Hide the Recommended section where supported' (
        New-SettingValue "$user\Explorer" HideRecommendedSection 1
    ) 22621
    New-Preference DisableStartPhoneLink 'Hide the mobile device in Start' (
        New-SettingValue "$cv\Start\Companions\Microsoft.YourPhone_8wekyb3d8bbwe" IsEnabled 0
    ) 22621
    New-Preference DisableStoreSearchSuggestions 'Restrict Store suggestions in Windows Search' (
        New-SettingValue 'StoreCache' ReadRestriction 1 Store
    ) 22621 -Warning 'Blocks this account from reading its Store suggestion cache. This can affect Store search. Close Store first.'
    $layout = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'BloatBlaster\EmptyStart-v3.json'
    New-Preference ClearStartAllUsers 'Clear Start pins for all users at next sign-in' @(
        New-SettingValue "$machine\Explorer" ConfigureStartPinsJSON $layout ExpandString
        New-SettingValue "$machine\Explorer" ConfigureStartPins 1
    ) 26100 -Warning 'Undo restores the layout policy only. Previously cleared personal pins cannot be recovered.'
    $group = 'Taskbar and Explorer'
    New-Preference TaskbarAlignLeft 'Align the taskbar to the left' (New-SettingValue $advanced TaskbarAl 0) 22000
    New-Preference EnableEndTask 'Show End task on the taskbar menu' (
        New-SettingValue "$advanced\TaskbarDeveloperSettings" TaskbarEndTask 1
    ) 22631
    New-Preference DisableWidgets 'Disable Widgets and hide its taskbar button' @(
        New-SettingValue "$policy\Dsh" AllowNewsAndInterests 0
        New-SettingValue $advanced TaskbarDa 0
    ) 22000
    New-Preference HideChat 'Hide Chat and Meet Now' @(
        New-SettingValue $advanced TaskbarMn 0
        New-SettingValue "$cv\Policies\Explorer" HideSCAMeetNow 1
    ) 19041 22621
    New-Preference ShowKnownFileExt 'Show file extensions' (New-SettingValue $advanced HideFileExt 0)
    New-Preference DisableSettingsHome 'Hide the Home page in Settings' (
        New-SettingValue "$localPolicy\Explorer" SettingsPageVisibility 'hide:home' String
    ) 22621
    $group = 'Security'
    New-Preference DisableBitlockerAutoEncryption 'Prevent automatic device encryption' (
        New-SettingValue 'HKLM\SYSTEM\CurrentControlSet\Control\BitLocker' PreventDeviceEncryption 1
    ) 22000 -Warning 'Future data could remain unencrypted. Existing drives stay encrypted.'
}
