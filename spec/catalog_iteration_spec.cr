require "./spec_helper"

describe "Algorithm enumeration" do
  it "yields full and enabled names in the same order as independent snapshots" do
    {Oqs::KEM, Oqs::Signature}.each do |catalog|
      names = [] of String
      catalog.each_supported_algorithm { |name| names << name }
      names.should eq(catalog.supported_algorithms)
      names.clear
      catalog.each_enabled_algorithm { |name| names << name }
      names.should eq(catalog.enabled_algorithms)
      names.clear
      catalog.each_supported_algorithm do |name|
        names << name
        break
      end
      names.should eq(catalog.supported_algorithms.first(1))
    end
  end
end
