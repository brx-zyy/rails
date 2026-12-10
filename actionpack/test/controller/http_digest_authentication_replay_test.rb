# frozen_string_literal: true

require "abstract_unit"
require "active_support/key_generator"

class HttpDigestAuthenticationReplayTest < ActionController::TestCase
  class ReplayController < ActionController::Base
    before_action :authenticate

    def index
      render plain: params[:amount]
    end

    private
      def authenticate
        authenticate_or_request_with_http_digest("SuperSecret") do |username|
          { "pretty" => "please" }[username]
        end
      end
  end

  tests ReplayController

  setup do
    secret = "4fb45da9e4ab4ddeb7580d6a35503d99"
    @request.env["action_dispatch.key_generator"] = ActiveSupport::CachingKeyGenerator.new(
      ActiveSupport::KeyGenerator.new(secret)
    )
    @request.env["action_dispatch.http_auth_salt"] = "http authentication"
  end

  test "replayed digest authorization is accepted for a second POST with a different body" do
    # Obtain a valid server nonce for the POST endpoint.
    post :index
    assert_response :unauthorized

    credentials = ActionController::HttpAuthentication::Digest.decode_credentials(
      @response.headers["WWW-Authenticate"]
    )
    path_info = @request.env["PATH_INFO"].to_s
    credentials.merge!(
      username: "pretty",
      uri: path_info,
      nc: "00000001",
      cnonce: "0a4f113b"
    )
    @request.env["ORIGINAL_FULLPATH"] = path_info

    authorization = ActionController::HttpAuthentication::Digest.encode_credentials(
      "POST", credentials, "please", false
    )

    # First use of this authorization value.
    @request.env["HTTP_AUTHORIZATION"] = authorization
    post :index, params: { amount: "10" }
    assert_response :success
    assert_equal "10", @response.body

    # Replay the exact same header, including nonce, nc, cnonce and response,
    # while changing only the request body.
    @request.env["HTTP_AUTHORIZATION"] = authorization
    post :index, params: { amount: "10000" }
    assert_response :success
    assert_equal "10000", @response.body
  end
end
