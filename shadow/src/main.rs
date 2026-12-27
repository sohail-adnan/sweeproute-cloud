//! Shadow binary entry: prints the module registry. This exists to
//! measure a release bundle size in CI; it is not deployed.
fn main() {
    for module in sweeproute_cloud_shadow::MODULES {
        println!(
            "{} {} compiled={}",
            module.name,
            module.feature,
            sweeproute_cloud_shadow::compiled_in(module)
        );
    }
}
