require "./spec_helper"

describe "Public name lookup" do
  {% for family in [Oqs::KEM, Oqs::Signature] %}
    it "matches alternate ASCII casing across the {{family}} catalog" do
      enabled = {{family}}.enabled_algorithms
      {{family}}.supported_algorithms.each do |name|
        mixed = name.chars.map_with_index { |c, i| i.even? ? c.upcase : c.downcase }.join
        [mixed, name.upcase, name.downcase].each do |variant|
          {{family}}.supported?(variant).should be_true
          {{family}}.enabled?(variant).should eq(enabled.includes?(name))
        end
      end
      ["", "Unlisted", "예제", "A\0B"].each do |unknown|
        {{family}}.supported?(unknown).should be_false
        {{family}}.enabled?(unknown).should be_false
      end
    end
  {% end %}
end
