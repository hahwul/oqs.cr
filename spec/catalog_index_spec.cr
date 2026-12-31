require "./spec_helper"

describe "Indexed public names" do
  {% for family in [Oqs::KEM, Oqs::Signature] %}
    it "reads {{family}} public names in list order without exposing the catalog" do
      supported = {{family}}.supported_algorithms
      enabled = {{family}}.enabled_algorithms
      (-supported.size-1..supported.size).each do |i|
        {{family}}.supported_algorithm_at?(i).should eq(supported[i]?)
        {{family}}.enabled_algorithm_at?(i).should eq(enabled[i]?)
      end
      supported.clear
      enabled.clear
      {{family}}.supported_algorithm_at?(0).should eq({{family}}.supported_algorithms.first?)
      {{family}}.enabled_algorithm_at?(-1).should eq({{family}}.enabled_algorithms.last?)
    end
  {% end %}
end
