from django.utils.html import format_html
from workos import BadRequestError, TransportError, WorkOSError
from django.utils.translation import gettext_lazy as _
from workos_login.models import LoginRule, UserLogin, LoginMethods, LogoutMethods

from django.contrib import admin
from django import forms
from workos_login.connections import get_connection_status, get_portal_link
from workos_login.utils import has_sandbox_credentials


class LoginRuleAdminForm(forms.ModelForm):
    class Meta:
        model = LoginRule
        fields = '__all__'

    def clean(self):
        cleaned_data = super().clean()
        sso_logout_method = cleaned_data.get('sso_logout_method')
        custom_logout_url = cleaned_data.get('custom_logout_url')
        if sso_logout_method == LogoutMethods.CUSTOM_URL and not custom_logout_url:
            self.add_error('custom_logout_url', _("This field is required when SSO Logout Method is set to Custom URL."))
        return cleaned_data


class LoginRuleAdmin(admin.ModelAdmin):
    form = LoginRuleAdminForm
    list_display = ("name", "priority", "method")
    filter_horizontal = ("jit_groups",)
    readonly_fields = ('portal_link', 'connection_status')

    def get_fieldsets(self, request, obj=None):
        general = ["name", "method", "priority"]
        # If there are no sandbox credentials - leave the default of production only
        if has_sandbox_credentials():
            general.append("environment")
        # Only show email validation option for username/password rules
        if obj and obj.method == LoginMethods.USERNAME:
            general.append("require_validated_email")

        sso = ["connection_id", "organization_id", "connection_status", "saved_attributes",
               "jit_creation_type", "jit_groups", "portal_link",
               "auto_update", "sso_logout_method", "custom_logout_url"]

        return (
            (None, {"fields": general}),
            ("Users this rule applies to", {"fields": ("email_regex", "lookup_attributes")}),
            ("SSO Options", {"fields": sso}),
            ("MFA Options", {"fields": ("totp_organization_name",)}),
        )

    @admin.display(
        description='Portal Link',
    )
    def portal_link(self, obj):
        if obj and obj.organization_id:
            try:
                link = get_portal_link(obj)
                return format_html("<a href='{}'>Link to WorkOS Portal</a>", link)
            except BadRequestError:
                return _("You cannot have a portal link unless you set an Admin Portal Redirect Link")
            except (WorkOSError, TransportError):
                return _("Unable to generate a portal link from WorkOS.")
        return _("Only available for SSO with organization ID set.")

    @admin.display(
        description='Connection Status',
    )
    def connection_status(self, obj):
        if not obj or not (obj.connection_id or obj.organization_id):
            return _("Only available for SSO with connection or organization ID set.")
        try:
            connection = get_connection_status(obj)
        except (WorkOSError, TransportError):
            return _("Unable to fetch connection status from WorkOS.")
        if not connection:
            return _("No connection configured yet.")
        return format_html(
            "State: {}<br>Type: {}<br>Name: {}",
            connection.state, connection.connection_type, connection.name,
        )

class UserLoginAdmin(admin.ModelAdmin):
    list_display = ("user", "user_email", "rule")
    list_filter = ("rule",)
    readonly_fields = fields = ("mfa_factor", "mfa_type", "sso_id", "idp_id", "user", "rule", "created_at", "last_modified")
    search_fields = ("user__username", "user__first_name", "user__last_name", "user__email")

    @admin.display(description='Email', ordering='user__email')
    def user_email(self, obj):
        return obj.user.email if obj.user else None


admin.site.register(LoginRule, LoginRuleAdmin)
admin.site.register(UserLogin, UserLoginAdmin)
