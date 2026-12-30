<#-- The one template of this theme. Keycloak keeps footer.ftl empty and asks a theme to override it. No setting does what
     it does: Keycloak's passkey page (webauthn-authenticate.ftl) has no place for the buttons of outside sign-ins, and the
     page where a passkey is made suggests the same name each time, while a person may use a name only once. -->
<#import "social-providers.ftl" as outside>
<#-- The page where a passkey is made: the suggested name gets the date and the time (UTC). Everything else is said as it was. -->
<#if excludeCredentialIds??>
  <#assign said = msg>
  <#function named key values...>
    <#if key == "webauthn-registration-init-label"><#return said(key) + .now?string(" yyyy-MM-dd HH:mm:ss")></#if>
    <#if values?size == 0><#return said(key)></#if>
    <#return said(key, values[0])>
  </#function>
  <#global msg = named>
</#if>
<#macro content>
  <#-- Nobody is known yet: this is the page where people sign in. -->
  <#if challenge?? && (isUserIdentified!"") == "false" && (social.providers)?has_content>
    <div class="${properties.kcLoginMainBody!} door-more">
      <#-- The page that asks for the e-mail address first (recovery codes) shows the buttons itself. -->
      <#if pageId != "login-username"><@outside.show social=social/></#if>
      <#list social.providers as p>
        <#if p.providerId == "google"><p id="door-google-note" class="door-note">${msg("doorGoogleNote")}</p></#if>
      </#list>
    </div>
  </#if>
  <#-- The page where a passkey is made. -->
  <#if excludeCredentialIds??>
    <div class="${properties.kcLoginMainBody!} door-more">
      <p id="door-second-key" class="door-note">${msg("doorSecondKey")}
        <a href="/realms/${realm.name?url("UTF-8")}/account/account-security/signing-in">${msg("doorSecondKeyLink")}</a></p>
    </div>
  </#if>
</#macro>
